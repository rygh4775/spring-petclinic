#!/usr/bin/env python3
"""Post the policy gate's decision and the review agents' verified findings to the pull request as one
comment, updated in place on every run.

Usage: comment.py [--gate gate.json] [--results <dir with verified.sarif and report.json>]
                  --repo owner/name --pr <number> [--dry-run]
The GitHub token is read from GITHUB_TOKEN.
"""

import argparse
import json
import os
import sys
import urllib.request

MARKER = "<!-- gated-review -->"
API = "https://api.github.com"
BOT_LOGIN = "github-actions[bot]"
MAX_BODY = 60000  # GitHub rejects comment bodies over 65536 characters


RECOMMENDED_ACTIONS = ("BLOCK", "Deploy with Caution", "Standard Deployment")  # of a managed review service; shown, never enforced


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
    review_agents = [props["review_agent"]] + [s["review_agent"] for s in props.get("also_reported_by", [])]
    verification = props.get("verification", {})
    origin = "이번 변경으로 발생" if props["origin"] == "introduced" else "기존 문제"
    lines = [
        f"**{clean(result['message']['text'])}**",
        f"[`{path}:{start}`]({link}) · {origin} · 리뷰 에이전트: {', '.join(review_agents)}",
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


def gate_section(gate):
    """The policy gate's decision: what blocks, what is noted, and the human review the tier requires."""
    decision = gate["decision"]
    blocked = not decision["allow"]
    verdict = "차단" if blocked else "통과"
    if blocked and not gate.get("enforce", True):
        verdict = "차단 사유 있음 (권고 모드라 머지를 막지 않음)"
    summary = decision["summary"]
    parts = [
        f"## 정책 게이트: {verdict}",
        "",
        f"위험 티어 **{decision['tier']}** · 변경 {decision['changed_lines']}줄 · 커밋 `{gate['head'][:10]}` · "
        f"important {summary['important']}건, minor {summary['minor']}건",
        "",
        f"필요한 사람 리뷰: {decision['review_depth']} (승인 {decision['required_approvals']}명)",
    ]
    provenance = gate.get("provenance") or {}
    if provenance.get("agent_authored"):
        models = ", ".join(provenance.get("models") or ["모델 미기록"])
        requesters = ", ".join(provenance.get("requesters") or ["요청자 미기록"])
        parts += [
            "",
            f"작성: AI 에이전트 ({clean(models)}) · 요청자: {clean(requesters)}. "
            "요청자는 이 변경의 작성자이므로 리뷰어 수에 포함되지 않습니다.",
        ]
    if decision["fast_path"]:
        parts += ["", "발견 사항이 없는 저위험 변경이라 승인자 1명 확인으로 바로 진행할 수 있습니다."]
    if decision["deny"]:
        parts += ["", "### 차단 사유"] + [f"- {clean(m)}" for m in decision["deny"]]
    if decision["warn"]:
        parts += ["", "### 참고"] + [f"- {clean(m)}" for m in decision["warn"]]
    parts += ["", f"<sub>정책 버전 {gate.get('policy_version', '?')}, 표준 버전 {gate.get('standards_version') or '?'}. "
        "머지 여부의 최종 결정은 사람이 합니다.</sub>"]
    return parts


def review_agents_section(report, results, repo):
    """The review agents' verified findings, most severe first."""
    link_sha = report["head"]
    counts = report["counts"]

    def pick(status, severity=None):
        return [
            r
            for r in results
            if r["properties"]["verification"]["status"] == status
            and (severity is None or r["properties"]["severity"] == severity)
        ]

    important, minor, human = pick("verified", "important"), pick("verified", "minor"), pick("needs_human")
    parts = [f"## AI 리뷰 에이전트: important {len(important)}건, minor {len(minor)}건"]
    if report.get("missing_review_agents"):
        parts += [
            "",
            f"> **리뷰 미완료:** 다음 리뷰 에이전트가 결과를 내지 못했습니다: {', '.join(report['missing_review_agents'])}. "
            "해당 영역은 리뷰되지 않았습니다.",
        ]
    if report.get("unavailable_review_agents"):
        parts += [
            "",
            f"> **참고:** 선택 리뷰 에이전트가 결과를 내지 못했습니다: {', '.join(report['unavailable_review_agents'])}. "
            "게이트 판정에는 영향을 주지 않습니다.",
        ]
    for title, group in (("Important", important), ("Minor", minor), ("사람의 판단 필요", human)):
        if group:
            parts += ["", f"### {title}"]
            for result in group:
                parts += ["", finding_block(result, repo, link_sha), "", "---"]
    for agent in report.get("review_agents", []):
        if agent.get("recommended_action") in RECOMMENDED_ACTIONS:  # only the known values: the field comes from the service's report
            parts += [
                "",
                f"> **참고:** {clean(str(agent.get('review_agent')))}의 배포 권고는 **{agent['recommended_action']}** 입니다. "
                "참고용이며 게이트 판정에는 영향을 주지 않습니다.",
            ]
    if not (important or minor or human) and not report.get("missing_review_agents"):
        parts += ["", "리뷰 에이전트가 검증된 발견 사항을 보고하지 않았습니다. 리뷰 에이전트가 찾지 못했다는 뜻이지, 문제가 없다는 뜻은 아닙니다."]
    review_agents = ", ".join(f"{s.get('review_agent')} ({s.get('model')})" for s in report.get("review_agents", []))
    parts += [
        "",
        f"<sub>리뷰 에이전트: {review_agents or '없음'}. 보고 {counts['reported']}건, 인용 불일치로 폐기 "
        f"{counts['discarded_unanchored']}건, 중복 묶음 {counts['grouped_duplicates']}건, 판정 모델이 기각 "
        f"{counts['rejected_by_judge']}건.</sub>",
    ]
    return parts


def build_body(gate=None, report=None, results=(), repo="", failed_commit=None):
    """One comment for the whole run: the gate decision first, then the review agents' findings.

    When the review agents did not run for this commit the comment says so, so an earlier revision's
    findings are never left standing as if they described the current one."""
    if failed_commit:
        return "\n".join(
            [
                MARKER,
                "## 정책 게이트: 평가 실패",
                "",
                f"커밋 `{failed_commit[:10]}`에 대한 정책 평가가 끝나지 못했습니다. 이 커밋에는 판정이 없으며, "
                "이전 커밋의 판정은 더 이상 유효하지 않습니다. 워크플로 로그를 확인해 주세요.",
            ]
        )
    parts = [MARKER]
    if gate:
        parts += gate_section(gate) + [""]
    if report:
        parts += review_agents_section(report, list(results), repo)
    else:
        parts += ["## AI 리뷰 에이전트", "", "이 커밋에서는 리뷰 에이전트가 실행되지 않았습니다 (T1 변경이거나 결정적 게이트 실패)."]
    body = "\n".join(parts)
    if len(body) > MAX_BODY:
        note = "\n\n> 코멘트 길이 제한으로 일부 발견 사항이 생략되었습니다. 전체 목록은 워크플로의 `verified-findings` 아티팩트에 있습니다."
        body = body[: MAX_BODY - len(note)].rsplit("\n---", 1)[0] + note
    return body


def github(method, url, token, payload=None):
    request = urllib.request.Request(
        url,
        method=method,
        data=json.dumps(payload).encode() if payload is not None else None,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "gated-review",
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
    parser.add_argument("--gate", help="gate.json written by policy_gate.py")
    parser.add_argument("--results", help="Directory with verified.sarif and report.json, if the review agents ran")
    parser.add_argument("--repo", required=True)
    parser.add_argument("--pr", required=True)
    parser.add_argument("--failed-commit", help="Report that the gate could not be evaluated for this commit")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    gate = report = None
    results = []
    if args.gate:
        with open(args.gate, encoding="utf-8") as f:
            gate = json.load(f)
    if args.results and os.path.isfile(os.path.join(args.results, "report.json")):
        with open(os.path.join(args.results, "report.json"), encoding="utf-8") as f:
            report = json.load(f)
        with open(os.path.join(args.results, "verified.sarif"), encoding="utf-8") as f:
            results = [r for run in json.load(f)["runs"] for r in run["results"]]

    body = build_body(gate, report, results, args.repo, args.failed_commit)
    if args.dry_run:
        print(body)
        return 0
    comment = upsert_comment(args.repo, args.pr, body, os.environ["GITHUB_TOKEN"])
    print(f"Comment: {comment.get('html_url')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
