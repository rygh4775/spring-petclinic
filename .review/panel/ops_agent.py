#!/usr/bin/env python3
"""Run the operations seat on AWS Ops Agent (Code Change Risk Analysis) and write its findings as SARIF.

The seat asks the agent space for a static review of the same commit range the other seats review
(base commit to the checked-out merge commit), waits for it, and converts the risks in the review
report into the panel's finding contract. The agent cites lines but does not quote them, so the
quote is copied from the reviewed commit; the verification job then anchors and judges it like
any other finding. It never approves or blocks.

The seat fails, and the workflow then runs the model-backed operations seat instead, when the
review does not finish in time, ends without a recommendation about the change (for example
for lack of permissions or data), names a commit other than the one requested, or reports a
critical or high risk that cannot be tied to a line of the reviewed commit.

Usage: ops_agent.py --seat operations --repo <checkout> --base <sha> --head <sha>
                    --repository <owner/name> --agent-space <id> --output <file.sarif>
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
REVIEWED = {"BLOCK", "Deploy with Caution", "Standard Deployment"}  # recommended actions of a review that ran


def task_description(repository, base, head):
    """Input of a Code Change Risk Analysis task: the commit range to review, at static depth.

    Commits, not branch names, so the review cannot drift to a later push."""
    return json.dumps(
        {
            "agentInput": {
                "content": {"githubPrContent": [{"repository": repository, "headBranch": head, "base": base}]},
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
    reviewed commit, or None. Returns (findings, skipped): skipped lists the severity of each
    risk that has no usable location (no file, no such line, or a blank line), because such a
    risk cannot be anchored or judged."""
    findings, skipped = [], []
    for risk in report.get("risks") or []:
        path, start = risk.get("filePath"), risk.get("startLine")
        lines = lines_of(path) if path and isinstance(start, int) else None
        if not lines or not 1 <= start <= len(lines) or not lines[start - 1].strip():
            skipped.append("important" if (risk.get("severity") or "").lower() in IMPORTANT else "minor")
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


def run_review(client, space, description, title, deadline, poll=15):
    """Start the review task and wait for it. Returns (task, journal records).

    deadline is a time.monotonic() value that bounds the whole exchange, paging included."""

    def check(doing):
        if time.monotonic() > deadline:
            raise TimeoutError(f"out of time while {doing}")

    task = client.create_backlog_task(
        agentSpaceId=space,
        taskType="CODE_CHANGE_RISK_ANALYSIS",
        priority="MEDIUM",
        title=title[:400],
        description=description,
        clientToken=uuid.uuid4().hex,
    )["task"]
    print(f"task={task['taskId']}", flush=True)
    while task["status"] not in DONE:
        check(f"the review was {task['status']}")
        time.sleep(poll)
        task = client.get_backlog_task(agentSpaceId=space, taskId=task["taskId"])["task"]
    if task["status"] != "COMPLETED":
        raise RuntimeError(f"review ended as {task['status']}")
    records, token = [], None
    while True:
        check("reading the review journal")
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
    parser.add_argument("--base", required=True, help="Base commit of the range to review")
    parser.add_argument("--head", required=True, help="Head commit of the range to review (the checked-out merge commit)")
    parser.add_argument("--repository", required=True)
    parser.add_argument("--agent-space", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--timeout", type=int, default=720)
    args = parser.parse_args()

    import boto3
    from botocore.config import Config

    config = common.load_config()
    client = boto3.client(
        "devops-agent",
        region_name=config["region"],
        config=Config(connect_timeout=10, read_timeout=30, retries={"max_attempts": 3}),
    )
    started = time.monotonic()
    base, head = (common.git(args.repo, "rev-parse", f"{ref}^{{commit}}").strip() for ref in (args.base, args.head))
    task, records = run_review(
        client,
        args.agent_space,
        task_description(args.repository, base, head),
        f"Gated review: {args.repository} {base[:10]}..{head[:10]}",
        started + args.timeout,
    )
    report = final_report(records)
    if report is None:
        print("The review finished without a report", file=sys.stderr)
        return 1
    action = report.get("recommendedAction")
    if action not in REVIEWED:
        # "Request Permissions", "Insufficient Data" or an unknown value: the change was not reviewed.
        print("The review did not reach a recommendation about the change", file=sys.stderr)
        return 1
    if reviewed_commits(report) - {base, head}:
        # The request named commits, so a report about another commit is not a review of this change.
        print("The review report refers to a commit that was not requested", file=sys.stderr)
        return 1

    def lines_of(path):
        try:
            return common.git(args.repo, "show", f"{head}:{path}").splitlines()
        except Exception:  # not a file at that commit
            return None

    findings, skipped = to_findings(report, lines_of, config["max_findings_per_seat"])
    if "important" in skipped:
        # A serious risk that cannot be shown at a line would vanish from the panel's result.
        print("The review reported a critical or high risk without a usable location", file=sys.stderr)
        return 1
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
                "recommended_action": action,
                "skipped_minor_without_location": len(skipped),
                "seconds": round(time.monotonic() - started),
                "usage": {},
            },
        ),
    )
    # Only counts and fixed words go to the job log: the report's text is derived from the pull
    # request and could otherwise inject workflow commands. The text itself is in the SARIF file.
    important = sum(1 for f in findings if f["severity"] == "important")
    print(
        f"{len(results)} finding(s) written ({important} important); "
        f"{len(skipped)} minor risk(s) skipped without a location; recommended action: {action}"
    )
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as e:  # the workflow falls back to the model-backed seat
        print(f"AWS Ops Agent seat failed: {type(e).__name__}: {' '.join(str(e).split())[:300]}", file=sys.stderr)
        sys.exit(1)
