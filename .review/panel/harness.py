"""Client for the review panel's Amazon Bedrock AgentCore Harness.

A seat runs as one harness session: an isolated microVM whose role can call the model and
nothing else. The session is prepared without the model (a checkout of the commit under review),
then the agent loop runs there with a shell and a file reader. The session holds no credential
for the repository, so the seat can read the code but cannot change the pull request.
"""

import json
import re
import uuid

WORK = "/tmp/work/repo"

CHECKOUT = r"""set -eu
rm -rf {work} && mkdir -p {work} && cd {work}
git init -q
git remote add origin https://github.com/{repository}.git
git fetch -q --depth 1 origin {sha}
git -c advice.detachedHead=false checkout -q FETCH_HEAD
test "$(git rev-parse HEAD)" = {sha}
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


def checkout(agentcore, arn, session, repository, sha):
    """Check out one commit of the repository in the session."""
    # Both values end up in a shell command in the session.
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise ValueError(f"unexpected repository name: {repository}")
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError(f"unexpected commit id: {sha}")
    _, err, code = run_command(agentcore, arn, session, CHECKOUT.format(work=WORK, repository=repository, sha=sha), 300)
    if code != 0:
        raise RuntimeError(f"session checkout failed ({code}): {' '.join(err.split())[-300:]}")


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
