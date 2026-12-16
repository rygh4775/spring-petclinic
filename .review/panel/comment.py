#!/usr/bin/env python3
"""Post the panel's verified findings to the pull request as one comment, updated in place on every run.

Usage: comment.py --results <dir with verified.sarif and report.json> --repo owner/name --pr <number> [--dry-run]
The GitHub token is read from GITHUB_TOKEN.
"""

import argparse
import json
import os
import sys
import urllib.request

MARKER = "<!-- gated-review-panel -->"
API = "https://api.github.com"


def clean(text):
    """Model-written text is untrusted: stop it from mentioning users or breaking out of the layout."""
    return " ".join(str(text).replace("@", "@\u200b").replace("<", "&lt;").split())


def finding_block(result, repo, head):
    props = result["properties"]
    location = result["locations"][0]["physicalLocation"]
    path, region = location["artifactLocation"]["uri"], location["region"]
    start, end = region["startLine"], region.get("endLine", region["startLine"])
    link = f"https://github.com/{repo}/blob/{head}/{path}#L{start}" + (f"-L{end}" if end != start else "")
    seats = [props["seat"]] + [s["seat"] for s in props.get("also_reported_by", [])]
    verification = props.get("verification", {})
    origin = "introduced by this change" if props["origin"] == "introduced" else "pre-existing"
    lines = [
        f"**{clean(result['message']['text'])}**",
        f"[`{path}:{start}`]({link}) · {origin} · seats: {', '.join(seats)}",
        "",
        clean(props["explanation"]),
    ]
    if props.get("suggestion"):
        lines += ["", f"*Suggestion:* {clean(props['suggestion'])}"]
    if verification.get("reason"):
        confidence = verification.get("confidence")
        detail = f" ({verification.get('verdict')}, confidence {confidence:.2f})" if confidence is not None else ""
        lines += ["", f"*Verification{detail}:* {clean(verification['reason'])}"]
    return "\n".join(lines)


def build_body(report, results, repo, link_sha=None, advisory=True):
    link_sha = link_sha or report["head"]
    counts = report["counts"]

    def pick(status, severity=None):
        return [
            r
            for r in results
            if r["properties"]["verification"]["status"] == status
            and (severity is None or r["properties"]["severity"] == severity)
        ]

    important, minor, human = pick("verified", "important"), pick("verified", "minor"), pick("needs_human")
    parts = [
        MARKER,
        f"## AI review panel: {len(important)} important, {len(minor)} minor",
        "",
        f"Risk tier **{report.get('tier') or 'n/a'}** · {report.get('change_size') or 'no changes'} · "
        f"commit `{link_sha[:10]}`",
    ]
    if advisory:
        parts += ["", "> Advisory: these findings do not block merging. A person decides what to do with them."]
    for title, group in (("Important", important), ("Minor", minor), ("Needs a human decision", human)):
        if group:
            parts += ["", f"### {title}"]
            for result in group:
                parts += ["", finding_block(result, repo, link_sha), "", "---"]
    if not (important or minor or human):
        parts += ["", "The panel reported no verified findings. That means it found nothing, not that nothing is there."]
    seats = ", ".join(f"{s.get('seat')} ({s.get('model')})" for s in report.get("seats", []))
    parts += [
        "",
        f"<sub>Seats: {seats or 'none'}. Reported {counts['reported']}, discarded as unanchored "
        f"{counts['discarded_unanchored']}, merged duplicates {counts['merged_duplicates']}, rejected by the "
        f"judge {counts['rejected_by_judge']}.</sub>",
    ]
    return "\n".join(parts)


def github(method, url, token, payload=None):
    request = urllib.request.Request(
        url,
        method=method,
        data=json.dumps(payload).encode() if payload is not None else None,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "gated-review-panel",
        },
    )
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def upsert_comment(repo, pr, body, token):
    comments = github("GET", f"{API}/repos/{repo}/issues/{pr}/comments?per_page=100", token)
    existing = next((c for c in comments if MARKER in (c.get("body") or "")), None)
    if existing:
        return github("PATCH", f"{API}/repos/{repo}/issues/comments/{existing['id']}", token, {"body": body})
    return github("POST", f"{API}/repos/{repo}/issues/{pr}/comments", token, {"body": body})


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--results", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--pr", required=True)
    parser.add_argument("--link-sha", help="Commit to link findings to (the pull request head)")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    with open(os.path.join(args.results, "report.json"), encoding="utf-8") as f:
        report = json.load(f)
    with open(os.path.join(args.results, "verified.sarif"), encoding="utf-8") as f:
        results = [r for run in json.load(f)["runs"] for r in run["results"]]

    body = build_body(report, results, args.repo, args.link_sha)
    if args.dry_run:
        print(body)
        return 0
    comment = upsert_comment(args.repo, args.pr, body, os.environ["GITHUB_TOKEN"])
    print(f"Comment: {comment.get('html_url')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
