#!/usr/bin/env python3
"""Read the provenance of a change from its commit trailers.

A commit an AI agent wrote must say which agent and model wrote it and who asked for it:

    Agent: <tool that ran the agent>
    Agent-Model: <model id>
    Requested-By: <person who directed the agent>

Optional: Agent-Session, Spec, Standards-Version. The trailers should be written by the tooling
that runs the agent. The requester is the change's author and does not count as its reviewer.

Usage: provenance.py --repo <checkout> --base <sha> --head <sha>
"""

import argparse
import json
import re
import subprocess
import sys

REQUIRED = ["Agent", "Agent-Model", "Requested-By"]
OPTIONAL = ["Agent-Session", "Spec", "Standards-Version"]
AGENT_CO_AUTHOR = re.compile(
    r"^Co-Authored-By:.*(claude|codex|copilot|kiro|gemini|cursor|devin|aider|gpt|\[bot\])", re.IGNORECASE | re.MULTILINE
)


def trailers(message):
    found = {}
    for name in REQUIRED + OPTIONAL:
        match = re.search(rf"^{re.escape(name)}:[ \t]*(\S.*)$", message, re.IGNORECASE | re.MULTILINE)
        if match:
            found[name] = match.group(1).strip()
    return found


def commit_provenance(sha, message):
    found = trailers(message)
    agent_authored = bool(AGENT_CO_AUTHOR.search(message)) or "Agent" in found or "Agent-Model" in found
    return {
        "sha": sha,
        "agent_authored": agent_authored,
        "trailers": found,
        "missing": [name for name in REQUIRED if name not in found] if agent_authored else [],
    }


def summarise(commits):
    agent_commits = [c for c in commits if c["agent_authored"]]
    incomplete = [c for c in agent_commits if c["missing"]]

    def values(name):
        return sorted({c["trailers"][name] for c in agent_commits if name in c["trailers"]})

    return {
        "agent_authored": bool(agent_commits),
        "complete": not incomplete,
        "commits": len(commits),
        "agent_commits": len(agent_commits),
        "incomplete_commits": [{"sha": c["sha"][:10], "missing": c["missing"]} for c in incomplete],
        "agents": values("Agent"),
        "models": values("Agent-Model"),
        "requesters": values("Requested-By"),
    }


def read(repo, base, head):
    def git(*args):
        return subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True, text=True).stdout

    shas = git("log", "--format=%H", f"{base}..{head}").split()
    # A pull request job checks out a synthetic merge of the branch into the base; that commit is
    # not part of the change. Merge commits made on the branch itself are, and are checked.
    parents = git("log", "-1", "--format=%P", head).split()
    if len(parents) == 2 and parents[0] == git("rev-parse", base).strip():
        shas = [sha for sha in shas if sha != git("rev-parse", head).strip()]
    # Only the trailer block counts, so a trailer quoted in the body of a message is not provenance.
    return summarise(
        [commit_provenance(sha, git("log", "-1", "--format=%(trailers:only,unfold)", sha)) for sha in shas]
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", default=".")
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    args = parser.parse_args()
    print(json.dumps(read(args.repo, args.base, args.head), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
