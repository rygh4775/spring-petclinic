#!/usr/bin/env python3
"""Report what the remediation step did on the pull request, as one comment updated in place.

Usage: report.py --dir <dir with plan.json, check.json, summary.txt, agent.json> --repo owner/name
                 --pr <number> --head <sha> --state <planned|pushing|failed> [--detail text] [--dry-run]
The GitHub token is read from GITHUB_TOKEN.
"""

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "panel"))
import comment  # noqa: E402

MARKER = "<!-- gated-review-remediation -->"


def read_json(directory, name):
    path = os.path.join(directory, name)
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    return None


def build_body(plan, check, summary, agent, head, state, detail=None):
    plan = plan or {}
    lines = [MARKER]
    if state == "failed":
        title = "수정하지 못함"
    elif not plan.get("remediate"):
        title = "시도하지 않음"
    elif check and check.get("accepted"):
        title = "수정 커밋을 올립니다"
    elif check:
        title = "패치를 버렸습니다"
    else:
        title = "수정하지 못함"
    lines.append(f"## 자동 수정: {title}")
    facts = [f"대상 커밋 `{head[:10]}`"]
    if plan.get("gate"):
        facts.insert(0, f"실패한 게이트: {plan.get('gate_label', plan['gate'])}")
    if plan.get("remediate"):
        facts.append(f"시도 {plan['attempt']}/{plan['max_attempts']}회차")
    lines += [" · ".join(facts), ""]
    if not plan.get("remediate"):
        lines.append(plan.get("reason", "수정 계획을 만들지 못했습니다"))
    elif check and check.get("accepted") and state != "failed":
        lines.append(
            "에이전트의 패치가 검사를 통과했습니다. PR 브랜치에 커밋으로 올리고, 새 커밋에서 파이프라인이 처음부터 다시 실행됩니다. "
            "기존 승인은 무효가 되며, 수정 내용은 사람이 리뷰해야 합니다."
        )
    elif check and not check.get("accepted"):
        lines.append("에이전트의 패치가 다음 이유로 검사를 통과하지 못해 올리지 않았습니다. 사람이 처리해야 합니다.")
        lines += [f"- {reason}" for reason in check.get("reasons", [])]
    if detail:
        lines += ["", comment.clean(detail)]
    if summary and summary.strip():
        # Model-written text: escaped paragraph by paragraph, never rendered as markup.
        paragraphs = [comment.clean(p) for p in summary.split("\n") if p.strip()]
        lines += ["", "### 에이전트 요약", ""] + [f"> {p}\n>" for p in paragraphs[:20]]
    if agent:
        usage = agent.get("usage", {})
        lines += ["", f"<sub>모델 `{agent.get('model')}` · tool 호출 {usage.get('tool_calls', 0)}회 · "
                  f"토큰 {usage.get('totalTokens', 0):,} · 종료 사유 `{agent.get('stop_reason')}`</sub>"]
    return "\n".join(lines)[: comment.MAX_BODY]


def upsert(repo, pr, body, token):
    page = 1
    while True:
        comments = comment.github("GET", f"{comment.API}/repos/{repo}/issues/{pr}/comments?per_page=100&page={page}", token)
        for c in comments:
            if c.get("user", {}).get("login") == comment.BOT_LOGIN and (c.get("body") or "").startswith(MARKER):
                return comment.github("PATCH", f"{comment.API}/repos/{repo}/issues/comments/{c['id']}", token, {"body": body})
        if len(comments) < 100:
            break
        page += 1
    return comment.github("POST", f"{comment.API}/repos/{repo}/issues/{pr}/comments", token, {"body": body})


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--dir", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--pr", required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--state", choices=["planned", "pushing", "failed"], required=True)
    parser.add_argument("--detail")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    summary = ""
    summary_file = os.path.join(args.dir, "summary.txt")
    if os.path.isfile(summary_file):
        with open(summary_file, encoding="utf-8", errors="replace") as f:
            summary = f.read()
    body = build_body(read_json(args.dir, "plan.json"), read_json(args.dir, "check.json"), summary,
                      read_json(args.dir, "agent.json"), args.head, args.state, args.detail)
    if args.dry_run:
        print(body)
        return
    upsert(args.repo, args.pr, body, os.environ["GITHUB_TOKEN"])


if __name__ == "__main__":
    main()
