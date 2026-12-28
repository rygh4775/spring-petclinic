"""Review agent backed by the Code Change Risk Analysis of AWS Ops Agent instead of a harness session.

The runner asks the Agent Space for a static review of the same two commits the other review agents see
(the base commit and the merge commit under review); the service reads them from the connected GitHub
repository, so nothing is uploaded. The risks of the review report are converted to the review agents'
SARIF. The service cites lines but does not quote them, so the quoted code is read from the checkout;
the verification stage then treats these findings like any other. The report's recommended action is
recorded with the run and shown in the pull request comment; it never approves or blocks by itself.
"""

import json
import re
import signal
import sys
import time
import uuid

import common
import security_agent

MODEL = "aws-ops-agent"  # recorded as the finding's model; the service does not name the model it runs
REPORTS = ("release_analysis_report", "evidence_based_risk_analysis_report")  # journal record types, the final report first
ENDED = {"COMPLETED", "FAILED", "TIMED_OUT", "CANCELED", "SKIPPED"}
REVIEWED = ("BLOCK", "Deploy with Caution", "Standard Deployment")  # recommended actions of a review that looked at the change
QUOTE_LINES = 5


def task_description(repository, base, head, depth):
    """Input of a Code Change Risk Analysis task. Commits, not branch names, so the review cannot drift to a later push."""
    content = {"githubPrContent": [{"repository": repository, "headBranch": head, "base": base}]}
    return json.dumps({"agentInput": {"content": content, "metadata": {"reviewDepth": depth, "skipAutomatedTesting": True}}})


def final_report(records):
    """The review report among the journal records of an execution, or None."""
    for record_type in REPORTS:
        for record in records:
            if record.get("recordType") == record_type:
                content = record.get("content")
                report = (json.loads(content) if isinstance(content, str) else content or {}).get("report")
                if isinstance(report, dict):
                    return report
    return None


def commits_named(text):
    return set(re.findall(r"/(?:commit|blob)/([0-9a-f]{40})\b", text or ""))


def is_review_of(report, base, head):
    """Whether the report is about the requested change: it must name the reviewed commit as its 'to' revision,
    the base commit as its 'from' revision, and every code location must be in the reviewed commit,
    because the lines of its risks are read from that commit."""
    revisions = report.get("revisions") or {}
    named = {side: commits_named((revisions.get(side) or {}).get("revision")) for side in ("fromRevision", "toRevision")}
    risks = (report.get("risks") or []) + (report.get("preExistingRisks") or [])
    located = set().union(*(commits_named(risk.get("codeLocation")) for risk in risks))
    return named["toRevision"] == {head} and named["fromRevision"] == {base} and located <= {head}


def to_finding(risk, pre_existing, repo, head, changed_files, important):
    """Convert one risk of the report to the review agents' finding dict; the quote is read from the reviewed commit.

    A risk without a line of that commit keeps an empty quote: the verification stage discards it and counts it.
    A risk is reported as introduced when the service lists it as a risk of the change and the change touches the file."""
    path, start, end = risk.get("filePath") or "", risk.get("startLine"), risk.get("endLine")
    lines = security_agent.commit_lines(repo, head, path) if path and type(start) is int else None
    quote = ""
    if lines and 1 <= start <= len(lines):
        end = max(start, end) if type(end) is int else start
        quote = "\n".join([line for line in lines[start - 1 : end] if line.strip()][:QUOTE_LINES])
    else:
        start = end = 1
    severity = str(risk.get("severity") or "").lower()
    return {
        "file": path,
        "start_line": start,
        "end_line": end,
        "quoted_code": quote,
        "severity": "important" if severity in important else "minor",
        "origin": "pre_existing" if pre_existing or path not in changed_files else "introduced",
        "title": str(risk.get("title") or "").strip(),
        "explanation": f"[{severity or 'unrated'}] {str(risk.get('description') or '').strip()}",
        "suggestion": str(risk.get("suggestedFix") or "").strip(),
    }


def wait_for(client, settings, task, deadline, sleep=None, clock=time.monotonic):
    """Poll the task until it completes. Raises when it ends otherwise or the deadline passes; the caller cancels it."""
    while True:
        if task["status"] == "COMPLETED" and clock() <= deadline:
            return task
        if task["status"] in ENDED and task["status"] != "COMPLETED":
            raise SystemExit(f"Ops Agent review ended as {task['status']}")
        (sleep or time.sleep)(max(0, min(settings["poll_seconds"], deadline - clock())))
        if clock() >= deadline:  # checked after the wait, so no request starts once the time is up
            raise SystemExit(f"Ops Agent review did not finish in {settings['timeout_seconds']} s")
        task.update(client.get_backlog_task(agentSpaceId=settings["agent_space_id"], taskId=task["taskId"])["task"])  # in place: the caller sees the last status


def journal(client, space, execution_id, deadline, clock=time.monotonic):
    """Every journal record of the execution."""
    records, token = [], None
    while True:
        if clock() > deadline:
            raise SystemExit("Ops Agent review report could not be read in time")
        page = client.list_journal_records(agentSpaceId=space, executionId=execution_id, **({"nextToken": token} if token else {}))
        if clock() > deadline:  # a reply that arrives late is not a result either
            raise SystemExit("Ops Agent review report could not be read in time")
        records += page.get("records", [])
        token = page.get("nextToken")
        if not token:
            return records


def run(name, settings, config, repo, base, head, output, profile=None):
    import boto3

    from botocore.config import Config

    session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    limits = Config(connect_timeout=10, read_timeout=60, retries={"max_attempts": 3})  # no call may outlast the build
    client = session.client("devops-agent", region_name=config["region"], config=limits)
    space, repository = settings["agent_space_id"], settings["repository"]
    base = common.git(repo, "rev-parse", f"{base}^{{commit}}").strip()
    started = time.monotonic()
    deadline = started + settings["timeout_seconds"]  # for the whole run: retries and reading the report count
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))  # a cancelled build must reach the cleanup below
    request = dict(
        agentSpaceId=space,
        taskType="CODE_CHANGE_RISK_ANALYSIS",
        priority="MEDIUM",
        title=f"Gated review: {repository} {base[:10]}..{head[:10]}",
        description=task_description(repository, base, head, settings["review_depth"]),
        clientToken=uuid.uuid4().hex,  # the service returns the same task for the same token
    )
    task = None
    try:
        task = client.create_backlog_task(**request)["task"]
        print(f"task {task['taskId']} created", flush=True)
        task = wait_for(client, settings, task, deadline)
    except BaseException:  # failed, overdue, polling error or cancelled: do not leave the review running in the service
        try:
            if task is None:  # cut off between the request and its reply: the same token finds the task, if it was created
                task = client.create_backlog_task(**request)["task"]
            if task["status"] not in ENDED:
                client.update_backlog_task(agentSpaceId=space, taskId=task["taskId"], taskStatus="CANCELED")
                print(f"cancelled task {task['taskId']}", flush=True)
        except Exception as e:
            print(f"the review task could not be cancelled and may still be running: {type(e).__name__}", flush=True)
        raise

    report = final_report(journal(client, space, task["executionId"], deadline))
    if report is None:
        raise SystemExit("Ops Agent review finished without a report")
    action = report.get("recommendedAction")
    if action not in REVIEWED:  # for example a request for permissions or for more data: the change was not reviewed
        raise SystemExit("Ops Agent review did not reach a recommendation about the change")
    if not is_review_of(report, base, head):
        raise SystemExit("Ops Agent review report is not about the requested commits")

    changed_files = set(filter(None, common.git(repo, "diff", "--name-only", "--no-renames", "-z", base, head).split("\0")))
    important = settings["important_severities"]
    findings = [to_finding(risk, False, repo, head, changed_files, important) for risk in report.get("risks") or []]
    findings += [to_finding(risk, True, repo, head, changed_files, important) for risk in report.get("preExistingRisks") or []]
    extra = {"task_id": task["taskId"], "recommended_action": action, "seconds": int(time.monotonic() - started)}
    print(f"recommended action: {action}", flush=True)  # one of the fixed values above, not free text of the report
    return security_agent.write_report(name, MODEL, findings, config, repo, base, head, output, extra)
