"""Review agent backed by the code review of AWS Security Agent instead of a harness session.

The runner uploads a ZIP of the commit under review and the diff as a patch to the S3 bucket
connected to the Agent Space, starts a differential code review and converts the findings to
the review agents' SARIF. The service reports files and line ranges but no code, so the quoted
code is read from the checkout; the verification stage then treats these findings like any other.
"""

import html
import io
import signal
import subprocess
import sys
import time
import zipfile

import common

MODEL = "aws-security-agent"  # recorded as the finding's model; the service does not name the model it runs
QUOTE_LINES = 5


def source_zip(repo, head):
    """ZIP of every regular file of the commit's tree. Not `git archive`: that leaves out export-ignore paths, which the patch still names."""
    listing = subprocess.run(["git", "-C", str(repo), "ls-tree", "-r", "-z", head], check=True, capture_output=True).stdout
    entries = [entry.split("\t", 1) for entry in listing.decode("utf-8", "surrogateescape").split("\0") if entry]
    blobs = [(meta.split()[2], path) for meta, path in entries if meta.split()[0] in ("100644", "100755")]
    batch = subprocess.run(
        ["git", "-C", str(repo), "cat-file", "--batch"], input="".join(f"{sha}\n" for sha, _ in blobs).encode(), check=True, capture_output=True
    ).stdout
    buffer, offset = io.BytesIO(), 0
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for _, path in blobs:
            end = batch.index(b"\n", offset)
            size = int(batch[offset:end].split()[2])
            archive.writestr(path, batch[end + 1 : end + 1 + size])
            offset = end + 2 + size
    return buffer.getvalue()


def repo_path(reader, file_path):
    """The service reports paths inside its own copy of the source: return the longest suffix that is a file here."""
    parts = [p for p in file_path.split("/") if p]
    for i in range(len(parts)):
        candidate = "/".join(parts[i:])
        try:
            if reader.resolve(candidate).is_file():
                return candidate
        except ValueError:
            continue
    return None


def to_finding(finding, reader, important_levels):
    """Convert one Security Agent finding to the review agents' finding dict; `anchored` says whether its file was found here.

    Every finding of a differential review is reported as introduced by the change: the service raises it because of
    the change, also when it points at older code the change exposes, and a deletion leaves no added line to match."""
    places = []
    for location in finding.get("codeLocations") or []:
        path = repo_path(reader, location["filePath"])
        if path:
            places.append((path, location["lineStart"], max(location["lineEnd"], location["lineStart"]), location.get("label", "")))
    text = lambda key: html.unescape(finding.get(key) or "").strip()
    explanation = text("description")  # attackScript is left out: reproduction detail stays in the service, not in a PR comment
    if not places:  # nothing to anchor: the verification stage discards it and counts it
        raw = (finding.get("codeLocations") or [{}])[0]
        path, start, end, quote = raw.get("filePath", ""), raw.get("lineStart", 1), raw.get("lineEnd", 1), ""
    else:
        path, start, end, _ = places[0]
        lines = [line for line in reader.lines(path)[start - 1 : end] if line.strip()]
        quote = "\n".join(lines[:QUOTE_LINES])
        if places[1:]:
            explanation += "\n\nAlso involved: " + "; ".join(f"{p}:{s}-{e} ({label})" for p, s, e, label in places[1:])
    return {
        "file": path,
        "start_line": start,
        "end_line": end,
        "quoted_code": quote,
        "severity": "important" if finding.get("riskLevel") in important_levels else "minor",
        "origin": "introduced",
        "title": text("name"),
        "explanation": f"[{finding.get('riskLevel')} / {finding.get('riskType')}] {explanation}",
        "suggestion": text("remediationCode"),
        "anchored": bool(places),
    }


def wait_for(client, settings, job_id, sleep=time.sleep, clock=time.monotonic):
    """Poll the job until it completes. Raises when it ends otherwise or runs past the time limit; the caller stops it."""
    space, deadline = settings["agent_space_id"], clock() + settings["timeout_seconds"]
    while True:
        job = client.batch_get_code_review_jobs(agentSpaceId=space, codeReviewJobIds=[job_id])["codeReviewJobs"][0]
        if job["status"] == "COMPLETED":
            return job
        if job["status"] != "IN_PROGRESS":
            raise SystemExit(f"Security Agent code review ended as {job['status']}: {job.get('errorInformation')}")
        if clock() > deadline:
            raise SystemExit(f"Security Agent code review did not finish in {settings['timeout_seconds']} s")
        sleep(settings["poll_seconds"])


def fetch_findings(client, space, job_id):
    ids, token = [], None
    while True:
        page = client.list_findings(agentSpaceId=space, codeReviewJobId=job_id, **({"nextToken": token} if token else {}))
        ids += [summary["findingId"] for summary in page.get("findingsSummaries", [])]
        token = page.get("nextToken")
        if not token:
            break
    findings = []
    for i in range(0, len(ids), 10):
        batch = client.batch_get_findings(agentSpaceId=space, findingIds=ids[i : i + 10])
        if batch.get("notFound"):
            raise SystemExit(f"Security Agent findings could not be read: {batch['notFound']}")
        findings += batch["findings"]
    return findings


def run(name, settings, config, repo, base, head, output, run_id, profile=None):
    import boto3

    session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    s3 = session.client("s3", region_name=config["region"])
    client = session.client("securityagent", region_name=config["region"])
    bucket, space = settings["bucket"], settings["agent_space_id"]
    prefix = f"{settings['prefix']}/{head}/{run_id}"
    archive = source_zip(repo, head)
    diff = common.git(repo, "diff", "--no-renames", base, head)
    s3.put_object(Bucket=bucket, Key=f"{prefix}/source.zip", Body=archive)
    s3.put_object(Bucket=bucket, Key=f"{prefix}/change.patch", Body=diff.encode("utf-8"))  # the service only accepts a .patch name

    review = client.create_code_review(
        agentSpaceId=space,
        title=f"{head[:12]}-{run_id}",
        serviceRole=settings["service_role"],
        assets={"sourceCode": [{"s3Location": f"s3://{bucket}/{prefix}/source.zip"}]},
        codeRemediationStrategy="DISABLED",
        validationMode="DISABLED",
        maxTaskHours=settings["max_task_hours"],
    )
    job = client.start_code_review_job(
        agentSpaceId=space, codeReviewId=review["codeReviewId"], diffSource={"s3Uri": f"s3://{bucket}/{prefix}/change.patch"}
    )
    print(f"code review {review['codeReviewId']} job {job['codeReviewJobId']} started", flush=True)
    started = time.monotonic()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))  # a cancelled build must reach the cleanup below
    try:
        wait_for(client, settings, job["codeReviewJobId"])
    except BaseException:  # failed, overdue, polling error or cancelled: do not leave the job running in the service
        try:
            client.stop_code_review_job(agentSpaceId=space, codeReviewJobId=job["codeReviewJobId"])
            print(f"stopped code review job {job['codeReviewJobId']}", flush=True)
        except Exception as e:
            print(f"code review job {job['codeReviewJobId']} could not be stopped: {type(e).__name__}", flush=True)
        raise

    reader = common.RepoReader(repo)
    reported = [
        f
        for f in fetch_findings(client, space, job["codeReviewJobId"])
        if f.get("status") == "ACTIVE" and f.get("confidence") not in settings["skip_confidence"]
    ]
    findings = [to_finding(f, reader, settings["important_risk_levels"]) for f in reported]
    findings.sort(key=lambda f: f["severity"] != "important")
    # The limit applies to findings that can be anchored; the others are kept so the verification stage counts them as discarded.
    anchored = [f for f in findings if f.pop("anchored")]
    limit = config["max_findings_per_review_agent"]
    findings = anchored[:limit] + [f for f in findings if f not in anchored]
    properties = {
        "review_agent": name,
        "model": MODEL,
        "author_family": common.author_family(repo, base, head),
        "standards_version": "",
        "usage": {},
        "code_review_job_id": job["codeReviewJobId"],
        "seconds": int(time.monotonic() - started),
        "findings_over_limit": max(0, len(anchored) - limit),
    }
    results = [common.sarif_result(f, name, MODEL) for f in findings]
    common.write_json(output, common.sarif_document(f"review-agent/{name}", results, properties))
    print(f"{len(results)} finding(s) written to {output} after {properties['seconds']} s; {properties['findings_over_limit']} over the limit left out")
    for f in findings:
        print("  " + " ".join(f"[{f['severity']}/{f['origin']}] {f['file']}:{f['start_line']} {f['title']}".split()))
    return 0
