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
BOT_LOGIN = "github-actions[bot]"


def clean(text):
    """Model-written text is untrusted: it must not mention users, create links or inject markup."""
    text = " ".join(str(text).split())
    for old, new in (
        ("@", "@\u200b"),
        ("<", "&lt;"),
        ("[", "\\["),
        ("]", "\\]"),
        ("://", ":\u200b//"),
        ("www.", "www\u200b."),
    ):
        text = text.replace(old, new)
    return text


def finding_block(result, repo, head):
    props = result["properties"]
    location = result["locations"][0]["physicalLocation"]
    path, region = location["artifactLocation"]["uri"], location["region"]
    start, end = region["startLine"], region.get("endLine", region["startLine"])
    link = f"https://github.com/{repo}/blob/{head}/{path}#L{start}" + (f"-L{end}" if end != start else "")
    seats = [props["seat"]] + [s["seat"] for s in props.get("also_reported_by", [])]
    verification = props.get("verification", {})
    origin = "이번 변경으로 발생" if props["origin"] == "introduced" else "기존 문제"
    lines = [
        f"**{clean(result['message']['text'])}**",
        f"[`{path}:{start}`]({link}) · {origin} · 좌석: {', '.join(seats)}",
        "",
        clean(props["explanation"]),
    ]
    if props.get("suggestion"):
        lines += ["", f"*제안:* {clean(props['suggestion'])}"]
    if verification.get("reason"):
        confidence = verification.get("confidence")
        detail = f" ({verification.get('verdict')}, 신뢰도 {confidence:.2f})" if confidence is not None else ""
        lines += ["", f"*검증{detail}:* {clean(verification['reason'])}"]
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
        f"## AI 리뷰 패널: important {len(important)}건, minor {len(minor)}건",
        "",
        f"위험 티어 **{report.get('tier') or 'n/a'}** · 변경 규모: {report.get('change_size') or '없음'} · "
        f"커밋 `{link_sha[:10]}`",
    ]
    if report.get("missing_seats"):
        parts += [
            "",
            f"> **리뷰 미완료:** 다음 좌석이 결과를 내지 못했습니다: {', '.join(report['missing_seats'])}. "
            "해당 영역은 리뷰되지 않았습니다.",
        ]
    if advisory:
        parts += ["", "> 권고 모드: 아래 발견 사항은 머지를 막지 않습니다. 어떻게 처리할지는 사람이 결정합니다."]
    for title, group in (("Important", important), ("Minor", minor), ("사람의 판단 필요", human)):
        if group:
            parts += ["", f"### {title}"]
            for result in group:
                parts += ["", finding_block(result, repo, link_sha), "", "---"]
    if not (important or minor or human) and not report.get("missing_seats"):
        parts += ["", "패널이 검증된 발견 사항을 보고하지 않았습니다. 패널이 찾지 못했다는 뜻이지, 문제가 없다는 뜻은 아닙니다."]
    seats = ", ".join(f"{s.get('seat')} ({s.get('model')})" for s in report.get("seats", []))
    parts += [
        "",
        f"<sub>좌석: {seats or '없음'}. 보고 {counts['reported']}건, 인용 불일치로 폐기 "
        f"{counts['discarded_unanchored']}건, 중복 묶음 {counts['grouped_duplicates']}건, 판정 모델이 기각 "
        f"{counts['rejected_by_judge']}건.</sub>",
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


def own_comment(repo, pr, token):
    """The comment this pipeline posted earlier, if any: written by the Actions bot and starting with the marker."""
    page = 1
    while True:
        comments = github("GET", f"{API}/repos/{repo}/issues/{pr}/comments?per_page=100&page={page}", token)
        for c in comments:
            if c.get("user", {}).get("login") == BOT_LOGIN and (c.get("body") or "").startswith(MARKER):
                return c
        if len(comments) < 100:
            return None
        page += 1


def upsert_comment(repo, pr, body, token):
    existing = own_comment(repo, pr, token)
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
