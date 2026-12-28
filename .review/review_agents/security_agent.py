"""Review agent backed by the code review of AWS Security Agent instead of a harness session.

The runner uploads a ZIP of the commit under review and the diff as a patch to the S3 bucket
connected to the Agent Space, starts a differential code review and converts the findings to
the review agents' SARIF. The service reports files and line ranges but no code, so the quoted
code is read from the checkout; the verification stage then treats these findings like any other.
"""

import html
import io
import re
import signal
import subprocess
import sys
import time
import zipfile

import common
import harness
import verify

MODEL = "aws-security-agent"  # recorded as the finding's model; the service does not name the model it runs
QUOTE_LINES = 5
SOURCE_ROOT = re.compile(r"^/tmp/opt/source_code/[^/]+/(.+)$")  # where the service unpacks the ZIP, as observed in its findings


def source_zip(repo, head):
    """ZIP of every regular file of the commit's tree. Not `git archive`: that leaves out export-ignore paths, which the patch still names."""
    listing = subprocess.run(["git", "-C", str(repo), "ls-tree", "-r", "-l", "-z", head], check=True, capture_output=True).stdout
    entries = [entry.split("\t", 1) for entry in listing.decode("utf-8", "surrogateescape").split("\0") if entry]
    blobs = [(meta.split()[2], path) for meta, path in entries if meta.split()[0] in ("100644", "100755")]
    if sum(int(meta.split()[3]) for meta, _ in entries if meta.split()[1] == "blob") > harness.MAX_SNAPSHOT_BYTES:  # before any file is read
        raise SystemExit(f"the files of the commit are larger than {harness.MAX_SNAPSHOT_BYTES} bytes")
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


def commit_lines(repo, head, path):
    """Lines of a file as it is in the reviewed commit, or None when the commit has no such file."""
    done = subprocess.run(["git", "-C", str(repo), "show", f"{head}:{path}"], capture_output=True)
    return done.stdout.decode("utf-8", "replace").splitlines() if done.returncode == 0 else None


def to_finding(finding, repo, head, changed_files, important_levels):
    """Convert one Security Agent finding to the review agents' finding dict.

    Only a path under the service's source root that names a file of the reviewed commit is used, and the quote is read
    from that commit. A finding in a file the change touches is reported as introduced, also when the change only
    deleted lines there; one in an untouched file as pre-existing."""
    places = []
    for location in finding.get("codeLocations") or []:
        match = SOURCE_ROOT.match(location["filePath"])
        lines = commit_lines(repo, head, match.group(1)) if match else None
        if lines is not None:
            start, end = location["lineStart"], max(location["lineEnd"], location["lineStart"])
            if 1 <= start <= len(lines):  # a location that cannot be quoted must not hide one that can
                places.append((match.group(1), start, end, location.get("label", ""), lines))
    text = lambda key: html.unescape(finding.get(key) or "").strip()
    explanation = text("description")  # attackScript is left out: reproduction detail stays in the service, not in a PR comment
    if not places:  # nothing to anchor: the verification stage discards it and counts it
        raw = (finding.get("codeLocations") or [{}])[0]
        path, start, end, quote = raw.get("filePath", ""), raw.get("lineStart", 1), raw.get("lineEnd", 1), ""
    else:
        path, start, end, _, lines = places[0]
        quote = "\n".join([line for line in lines[start - 1 : end] if line.strip()][:QUOTE_LINES])
        if places[1:]:
            explanation += "\n\nAlso involved: " + "; ".join(f"{p}:{s}-{e} ({label})" for p, s, e, label, _ in places[1:])
    return {
        "file": path,
        "start_line": start,
        "end_line": end,
        "quoted_code": quote,
        "severity": "important" if finding.get("riskLevel") in important_levels else "minor",
        "origin": "introduced" if any(p[0] in changed_files for p in places) else "pre_existing",
        "title": text("name"),
        "explanation": f"[{finding.get('riskLevel')} / {finding.get('riskType')}] {explanation}",
        "suggestion": text("remediationCode"),
    }


def wait_for(client, settings, job_id, deadline, sleep=time.sleep, clock=time.monotonic):
    """Poll the job until it completes. Raises when it ends otherwise or the deadline passes; the caller stops it."""
    space = settings["agent_space_id"]
    while True:
        job = client.batch_get_code_review_jobs(agentSpaceId=space, codeReviewJobIds=[job_id])["codeReviewJobs"][0]
        if clock() > deadline:
            raise SystemExit(f"Security Agent code review did not finish in {settings['timeout_seconds']} s")
        if job["status"] == "COMPLETED":
            return job
        if job["status"] != "IN_PROGRESS":
            raise SystemExit(f"Security Agent code review ended as {job['status']}: {job.get('errorInformation')}")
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

    from botocore.config import Config

    session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    limits = Config(connect_timeout=10, read_timeout=60, retries={"max_attempts": 3})  # no call may outlast the build
    s3 = session.client("s3", region_name=config["region"], config=limits)
    client = session.client("securityagent", region_name=config["region"], config=limits)
    bucket, space = settings["bucket"], settings["agent_space_id"]
    prefix = f"{settings['prefix']}/{head}/{run_id}"
    deadline = time.monotonic() + settings["timeout_seconds"]  # for the whole run: uploads and retries count
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))  # a cancelled build must reach the cleanup below
    archive = source_zip(repo, head)
    # The patch as bytes, with every file as text: attributes of the pull request must not turn a change into "Binary files differ".
    diff = subprocess.run(
        ["git", "-C", str(repo), "diff", "--no-renames", "--text", "--no-textconv", "--no-ext-diff", base, head],
        check=True,
        capture_output=True,
    ).stdout
    # The uploads are inputs of one review: a lifecycle rule of the bucket expires this prefix after a day.
    s3.put_object(Bucket=bucket, Key=f"{prefix}/source.zip", Body=archive)
    s3.put_object(Bucket=bucket, Key=f"{prefix}/change.patch", Body=diff)  # the service only accepts a .patch name

    review = client.create_code_review(
        agentSpaceId=space,
        title=f"{head[:12]}-{run_id}",
        serviceRole=settings["service_role"],
        assets={"sourceCode": [{"s3Location": f"s3://{bucket}/{prefix}/source.zip"}]},
        codeRemediationStrategy="DISABLED",
        validationMode="DISABLED",
        maxTaskHours=settings["max_task_hours"],
    )
    print(f"code review {review['codeReviewId']} created; starting its job", flush=True)  # enough to find the job if the start is cut off
    job_id, started = None, time.monotonic()
    try:
        job_id = client.start_code_review_job(
            agentSpaceId=space, codeReviewId=review["codeReviewId"], diffSource={"s3Uri": f"s3://{bucket}/{prefix}/change.patch"}
        )["codeReviewJobId"]
        print(f"job {job_id} started", flush=True)
        wait_for(client, settings, job_id, deadline)
    except BaseException:  # failed, overdue, polling error or cancelled: do not leave the job running in the service
        try:
            if job_id is None:  # cut off between the request and its reply: look the job up
                jobs = client.list_code_review_jobs_for_code_review(agentSpaceId=space, codeReviewId=review["codeReviewId"])
                job_id = next((j["codeReviewJobId"] for j in jobs.get("codeReviewJobSummaries", [])), None)
            if job_id:
                client.stop_code_review_job(agentSpaceId=space, codeReviewJobId=job_id)
                print(f"stopped code review job {job_id}", flush=True)
        except Exception as e:
            print(f"code review job of {review['codeReviewId']} could not be stopped: {type(e).__name__}", flush=True)
        raise

    reported = [
        f
        for f in fetch_findings(client, space, job_id)
        if f.get("status") == "ACTIVE" and f.get("confidence") not in settings["skip_confidence"]
    ]
    changed_files = set(filter(None, common.git(repo, "diff", "--name-only", "--no-renames", "-z", base, head).split("\0")))
    findings = [to_finding(f, repo, head, changed_files, settings["important_risk_levels"]) for f in reported]
    extra = {"code_review_job_id": job_id, "seconds": int(time.monotonic() - started)}
    return write_report(name, MODEL, findings, config, repo, base, head, output, extra)


def write_report(name, model, findings, config, repo, base, head, output, extra):
    """Write the findings of a managed review service as the review agent's SARIF file. extra holds the service's own run properties."""
    findings = sorted(findings, key=lambda f: f["severity"] != "important")
    # The limit applies to findings that pass the anchor check; the others are kept so the verification stage counts them as discarded.
    reader, limit = common.RepoReader(repo), config["max_findings_per_review_agent"]
    passes = [verify.anchor(reader, common.sarif_result(f, name, model))[0] for f in findings]
    anchored = [f for f, ok in zip(findings, passes) if ok]
    findings = anchored[:limit] + [f for f, ok in zip(findings, passes) if not ok]
    properties = {
        "review_agent": name,
        "model": model,
        "author_family": common.author_family(repo, base, head),
        "standards_version": "",
        "usage": {},
        **extra,
        "findings_over_limit": max(0, len(anchored) - limit),
    }
    results = [common.sarif_result(f, name, model) for f in findings]
    common.write_json(output, common.sarif_document(f"review-agent/{name}", results, properties))
    print(f"{len(results)} finding(s) written to {output} after {properties['seconds']} s; {properties['findings_over_limit']} over the limit left out")
    for f in findings:
        print("  " + " ".join(f"[{f['severity']}/{f['origin']}] {f['file']}:{f['start_line']} {f['title']}".split()))
    return 0
