"""Client for the review panel's Amazon Bedrock AgentCore Harness.

A seat runs as one harness session: an isolated microVM whose role can call the model and
nothing else. The runner prepares it without the model, uploading a snapshot of the commit under
review, so the session needs neither the repository's history nor a credential for it. Then the
agent loop runs there with a shell and a file reader: it can read the code, not change the pull request.
"""

import base64
import hashlib
import json
import re
import subprocess
import uuid

WORK = "/tmp/work/repo"
ARCHIVE = "/tmp/work/snapshot.pack"
CHUNK = 60000  # characters of base64 per command; the service accepts commands up to 65536 characters
MAX_SNAPSHOT_BYTES = 20_000_000  # of the files, before compression: what the runner reads and the session unpacks

# One command per line and no && lists, so `set -e` stops at the first failure. Both can run twice: the SDK may resend a request.
PREPARE = """set -eu
rm -rf /tmp/work
mkdir -p {work}
"""

UNPACK = """set -eu
cat {archive}.[0-9]* > {archive}.b64
base64 -d {archive}.b64 > {archive}
echo "{digest}  {archive}" | sha256sum -c - > /dev/null
rm -rf {work}
git init -q {work}
git -C {work} unpack-objects -q < {archive}
git -C {work} read-tree -u --reset {tree}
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
    """The tree of one commit as (tree id, Git pack): its files without history. Git itself checks it out
    in the session, so names, modes and links are those of the commit, whatever its attributes say."""
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError(f"unexpected commit id: {sha}")
    git = lambda *args, **kwargs: subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, **kwargs).stdout
    entries = [e.split(b"\t")[0].split() for e in git("ls-tree", "-r", "-l", "-z", sha).split(b"\0") if e]
    if sum(int(size) for _, kind, _, size in entries if kind == b"blob") > MAX_SNAPSHOT_BYTES:  # before any file is read
        raise ValueError(f"the files of the commit are larger than {MAX_SNAPSHOT_BYTES} bytes")
    tree = git("rev-parse", sha + "^{tree}").decode().strip()
    return tree, git("pack-objects", "--revs", "--stdout", "-q", input=tree.encode() + b"\n")


def checkout(agentcore, arn, session, snapshot):
    """Check out a snapshot at WORK in the session, checking that it arrived intact."""
    tree, archive = snapshot

    def run(command):
        _, err, code = run_command(agentcore, arn, session, command, 120)
        if code != 0:
            raise RuntimeError(f"session checkout failed ({code}): {' '.join(err.split())[-300:]}")

    run(PREPARE.format(work=WORK))
    encoded = base64.b64encode(archive).decode("ascii")
    for number, start in enumerate(range(0, len(encoded), CHUNK)):
        # One file per chunk, so a request the SDK sends twice writes the same bytes. Base64 needs no quoting.
        run(f"printf %s '{encoded[start:start + CHUNK]}' > {ARCHIVE}.{number:05d}")
    run(UNPACK.format(work=WORK, archive=ARCHIVE, tree=tree, digest=hashlib.sha256(archive).hexdigest()))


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
