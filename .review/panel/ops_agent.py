#!/usr/bin/env python3
"""Run the operations seat on AWS Ops Agent (Code Change Risk Analysis) and write its findings as SARIF.

The seat asks the agent space for a static review of the pull request branch, waits for it,
and converts the risks in the review report into the panel's finding contract. The agent cites
lines but does not quote them, so the quote is copied from the pull request's head commit; the
verification job then anchors it against the checkout and judges it like any other finding. A
review that names a different commit is refused. It never approves or blocks.

Any failure exits non-zero, and the workflow then runs the model-backed operations seat instead.

Usage: ops_agent.py --seat operations --repo <checkout> --head-commit <sha> --repository <owner/name>
                    --head-branch <branch> --base-branch <branch> --agent-space <id> --output <file.sarif>
"""

import argparse
import json
import re
import sys
import time
import uuid

import common

MODEL = "aws-ops-agent"
REPORTS = ("release_analysis_report", "evidence_based_risk_analysis_report")  # final report first
DONE = {"COMPLETED", "FAILED", "TIMED_OUT", "CANCELED"}
IMPORTANT = {"critical", "high"}
MAX_QUOTE_LINES = 5


def task_description(repository, head_branch, base_branch):
    """Input of a Code Change Risk Analysis task: the branch to review, at static depth."""
    return json.dumps(
        {
            "agentInput": {
                "content": {"githubPrContent": [{"repository": repository, "headBranch": head_branch, "base": base_branch}]},
                "metadata": {"reviewDepth": "static-analysis", "skipAutomatedTesting": True},
            }
        }
    )


def final_report(records):
    """The review report among an execution's journal records, or None."""
    for record_type in REPORTS:
        for record in records:
            if record.get("recordType") == record_type:
                return json.loads(record["content"]).get("report")
    return None


def reviewed_commits(report):
    """Full commit ids the report links to, in its 'to' revision and in its risks' code locations.

    The agent writes these fields itself and sometimes names only the branch, so the set can be empty."""
    texts = [((report.get("revisions") or {}).get("toRevision") or {}).get("revision") or ""]
    texts += [risk.get("codeLocation") or "" for risk in report.get("risks") or []]
    return set(re.findall(r"/(?:commit|blob)/([0-9a-f]{40})\b", " ".join(texts)))


def to_findings(report, lines_of, limit):
    """Convert the report's risks into findings. lines_of(path) returns the file's lines at the
    reviewed commit, or None. Risks without a usable location are returned separately."""
    findings, skipped = [], []
    for risk in report.get("risks") or []:
        path, start = risk.get("filePath"), risk.get("startLine")
        lines = lines_of(path) if path and isinstance(start, int) else None
        if not lines or not 1 <= start <= len(lines):
            skipped.append(risk.get("title") or "")
            continue
        end = min(max(start, risk.get("endLine") or start), start + MAX_QUOTE_LINES - 1, len(lines))
        findings.append(
            {
                "file": path,
                "start_line": start,
                "end_line": end,
                "quoted_code": "\n".join(lines[start - 1 : end]),
                "severity": "important" if (risk.get("severity") or "").lower() in IMPORTANT else "minor",
                "origin": "introduced",
                "title": risk.get("title") or "",
                "explanation": risk.get("description") or "",
                "suggestion": risk.get("suggestedFix") or "",
            }
        )
    order = sorted(findings, key=lambda f: f["severity"] != "important")
    return order[:limit], skipped


def run_review(client, space, description, title, timeout, poll=15):
    """Start the review task and wait for it. Returns (task, journal records)."""
    task = client.create_backlog_task(
        agentSpaceId=space,
        taskType="CODE_CHANGE_RISK_ANALYSIS",
        priority="MEDIUM",
        title=title[:400],
        description=description,
        clientToken=uuid.uuid4().hex,
    )["task"]
    print(f"task={task['taskId']}", flush=True)
    deadline = time.monotonic() + timeout
    while task["status"] not in DONE:
        if time.monotonic() > deadline:
            raise TimeoutError(f"review still {task['status']} after {timeout}s")
        time.sleep(poll)
        task = client.get_backlog_task(agentSpaceId=space, taskId=task["taskId"])["task"]
    if task["status"] != "COMPLETED":
        raise RuntimeError(f"review ended as {task['status']}")
    records, token = [], None
    while True:
        page = client.list_journal_records(
            agentSpaceId=space, executionId=task["executionId"], **({"nextToken": token} if token else {})
        )
        records += page.get("records", [])
        token = page.get("nextToken")
        if not token:
            return task, records


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seat", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--head-commit", required=True, help="Commit of the pull request branch that must have been reviewed")
    parser.add_argument("--repository", required=True)
    parser.add_argument("--head-branch", required=True)
    parser.add_argument("--base-branch", required=True)
    parser.add_argument("--agent-space", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--timeout", type=int, default=720)
    args = parser.parse_args()

    import boto3

    config = common.load_config()
    client = boto3.client("devops-agent", region_name=config["region"])
    started = time.monotonic()
    task, records = run_review(
        client,
        args.agent_space,
        task_description(args.repository, args.head_branch, args.base_branch),
        f"Gated review: {args.repository} {args.head_branch} -> {args.base_branch}",
        args.timeout,
    )
    report = final_report(records)
    if report is None:
        print("The review finished without a report", file=sys.stderr)
        return 1
    other = reviewed_commits(report) - {args.head_commit}
    if other:
        # The branch moved while the review ran: its line numbers do not describe this commit.
        print(f"The review ran against {sorted(other)}, not {args.head_commit}", file=sys.stderr)
        return 1

    def lines_of(path):
        try:
            return common.git(args.repo, "show", f"{args.head_commit}:{path}").splitlines()
        except Exception:  # not a file at that commit
            return None

    findings, skipped = to_findings(report, lines_of, config["max_findings_per_seat"])
    results = [common.sarif_result(f, args.seat, MODEL) for f in findings]
    common.write_json(
        args.output,
        common.sarif_document(
            f"review-panel/{args.seat}",
            results,
            {
                "seat": args.seat,
                "model": MODEL,
                "task_id": task["taskId"],
                "recommended_action": report.get("recommendedAction"),
                "skipped_without_location": skipped,
                "seconds": round(time.monotonic() - started),
                "usage": {},
            },
        ),
    )
    print(f"{len(results)} finding(s) written to {args.output}; recommended action: {report.get('recommendedAction')}")
    for f in findings:
        print(f"  [{f['severity']}/{f['origin']}] {f['file']}:{f['start_line']} {f['title']}")
    for title in skipped:
        print(f"  skipped (no location in the reviewed commit): {title}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # the workflow falls back to the model-backed seat
        print(f"AWS Ops Agent seat failed: {type(e).__name__}: {str(e)[:300]}", file=sys.stderr)
        sys.exit(1)
