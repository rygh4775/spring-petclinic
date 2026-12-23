"""Client for the review panel's Amazon Bedrock AgentCore Harness.

A seat runs as one harness session: an isolated microVM whose role can call the model and
nothing else. The runner prepares it without the model, uploading a snapshot of the commit under
review, so the session needs neither the repository's history nor a credential for it. Then the
agent loop runs there with a shell and a file reader: it can read the code, not change the pull request.
"""

import base64
import hashlib
import io
import json
import re
import subprocess
import uuid
import zipfile

WORK = "/tmp/work/repo"
ARCHIVE = "/tmp/work/snapshot.zip"
CHUNK = 60000  # characters of base64 per command; the service accepts commands up to 65536 characters
MAX_SNAPSHOT_BYTES = 20_000_000  # of the files, before compression: what the runner reads and the session unpacks

# One command per line and no && lists, so `set -e` stops at the first failure. Both can run twice: the SDK may resend a request.
PREPARE = """set -eu
rm -rf /tmp/work
mkdir -p {work}
"""

UNPACK = """set -eu
rm -rf {work}
mkdir -p {work}
cat {archive}.[0-9]* > {archive}.b64
base64 -d {archive}.b64 > {archive}
echo "{digest}  {archive}" | sha256sum -c - > /dev/null
unzip -q {archive} -d {work}
"""


def client(config, profile=None):
    import boto3
    from botocore.config import Config

    session = boto3.Session(profile_name=profile) if profile else boto3.Session()
    limits = config["harness"]
    return session.client(
        "bedrock-agentcore",
        region_name=config["region"],
        config=Config(read_timeout=limits["timeout_seconds"] + 120, retries={"max_attempts": 2}),
    )


def new_session(seat):
    return f"review-{seat}-{uuid.uuid4()}"  # the service requires at least 33 characters


def run_command(agentcore, arn, session, command, timeout):
    """Run a shell command in the session, outside the agent loop. Returns (stdout, stderr, exit code)."""
    response = agentcore.invoke_agent_runtime_command(
        agentRuntimeArn=arn, runtimeSessionId=session, body={"command": command, "timeout": timeout}
    )
    out, err, code = [], [], None
    for event in response["stream"]:
        chunk = event.get("chunk", event)
        if "contentDelta" in chunk:
            out.append(chunk["contentDelta"].get("stdout", ""))
            err.append(chunk["contentDelta"].get("stderr", ""))
        elif "contentStop" in chunk:
            code = chunk["contentStop"].get("exitCode")
    return "".join(out), "".join(err), code


def snapshot(repo, sha):
    """The files of one commit as a zip archive, read from Git objects: `git archive` would apply the
    commit's own export-ignore and export-subst attributes and so hide or rewrite files."""
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError(f"unexpected commit id: {sha}")
    git = lambda *args: subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True).stdout
    entries = [e.split(b"\t", 1) for e in git("ls-tree", "-r", "-l", "-z", sha).split(b"\0") if b" blob " in e]  # no submodules
    if sum(int(meta.split()[3]) for meta, _ in entries) > MAX_SNAPSHOT_BYTES:  # checked before any file is read
        raise ValueError(f"the files of the commit are larger than {MAX_SNAPSHOT_BYTES} bytes")
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for meta, name in entries:
            info = zipfile.ZipInfo(name.replace(b"\\", b"\\\\").decode("utf-8", "backslashreplace"))  # any bytes are a valid Git name; names stay distinct
            info.external_attr = int(meta.split()[0], 8) << 16  # the Git mode: executable bit, symbolic link
            archive.writestr(info, git("cat-file", "blob", meta.split()[2].decode()), zipfile.ZIP_DEFLATED)
    return buffer.getvalue()


def checkout(agentcore, arn, session, archive):
    """Unpack a snapshot at WORK in the session, checking that it arrived intact."""

    def run(command):
        _, err, code = run_command(agentcore, arn, session, command, 120)
        if code != 0:
            raise RuntimeError(f"session checkout failed ({code}): {' '.join(err.split())[-300:]}")

    run(PREPARE.format(work=WORK))
    encoded = base64.b64encode(archive).decode("ascii")
    for number, start in enumerate(range(0, len(encoded), CHUNK)):
        # One file per chunk, so a request the SDK sends twice writes the same bytes. Base64 needs no quoting.
        run(f"printf %s '{encoded[start:start + CHUNK]}' > {ARCHIVE}.{number:05d}")
    run(UNPACK.format(work=WORK, archive=ARCHIVE, digest=hashlib.sha256(archive).hexdigest()))


def invoke(agentcore, config, session, system_prompt, prompt, model_id):
    """One turn of the agent loop. Returns (text after the last tool call, stop reason, usage)."""
    limits = config["harness"]
    response = agentcore.invoke_harness(
        harnessArn=limits["arn"],
        runtimeSessionId=session,
        systemPrompt=[{"text": system_prompt}],
        messages=[{"role": "user", "content": [{"text": prompt}]}],
        model={"bedrockModelConfig": {"modelId": model_id}},
        allowedTools=limits["allowed_tools"],
        maxIterations=limits["max_iterations"],
        maxTokens=limits["max_tokens"],
        timeoutSeconds=limits["timeout_seconds"],
    )
    text, stop_reason, usage, tools = [], None, {}, 0
    for event in response["stream"]:
        if "contentBlockStart" in event:
            if "toolUse" in event["contentBlockStart"].get("start", {}):
                tools += 1
                text = []  # keep only what the agent says after its last tool call
        elif "contentBlockDelta" in event:
            delta = event["contentBlockDelta"].get("delta", {})
            if "text" in delta:
                text.append(delta["text"])
        elif "messageStop" in event:
            stop_reason = event["messageStop"].get("stopReason")
        elif "metadata" in event:
            for key, value in (event["metadata"].get("usage") or {}).items():
                if isinstance(value, int):
                    usage[key] = usage.get(key, 0) + value
        else:
            for name in ("validationException", "internalServerException", "runtimeClientError"):
                if name in event:
                    raise RuntimeError(f"{name}: {event[name].get('message', event[name])}")
    return "".join(text).strip(), stop_reason, {**usage, "tool_calls": tools}


def add_usage(total, usage):
    for key, value in usage.items():
        total[key] = total.get(key, 0) + value
    return total


def json_object(text):
    """The JSON object in a model reply: the reply itself, or the reply inside one code fence."""
    body = text.strip()
    fenced = re.fullmatch(r"```(?:json)?\s*\n(.*)\n```", body, re.DOTALL)
    if fenced:
        body = fenced.group(1).strip()
    value = json.loads(body)
    if not isinstance(value, dict):
        raise ValueError("the reply is not a JSON object")
    return value
