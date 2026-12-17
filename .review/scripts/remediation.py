#!/usr/bin/env python3
"""Deterministic parts of the remediation step for a failed deterministic gate.

The agent that writes the fix runs elsewhere and only returns a patch. Everything that decides
whether an attempt is made, and whether the patch may be pushed, is here and is not a judgment:

  plan     which gate failed, whether it is one the agent may repair, and whether the pull
           request still has attempts left
  check    whether a patch stays inside the limits (paths, size, no suppressions, no skipped
           or deleted tests)
  message  the commit message, with the provenance trailers

Usage:
  remediation.py plan --repo <checkout> --base <sha> --head <sha> --findings <dir> --output plan.json
  remediation.py check --patch fix.patch --output check.json
  remediation.py message --plan plan.json --requested-by <login> [--summary summary.txt]
Configuration is read from ../remediation/remediation.json and ../tiers.json next to this script.
"""

import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
GATE_ORDER = ["secrets", "sast", "build", "sca", "iac"]
TEST_ANNOTATION = re.compile(r"@(Test|ParameterizedTest|RepeatedTest|TestFactory|TestTemplate)\b")


def load(name):
    with open(os.path.join(HERE, "..", name), encoding="utf-8") as f:
        return json.load(f)


def failed_gate(status):
    """The first gate that failed, from the `steps` context the gate job recorded."""
    for gate in GATE_ORDER:
        if (status.get(gate) or {}).get("outcome") == "failure":
            return gate
    return None


def count_attempts(messages, agent):
    """Commits of the pull request that this agent wrote, read from the trailer block only."""
    pattern = re.compile(rf"^Agent:[ \t]*{re.escape(agent)}[ \t]*$", re.IGNORECASE | re.MULTILINE)
    return sum(1 for message in messages if pattern.search(message))


def plan(status, attempts, config):
    gate = failed_gate(status)
    result = {"remediate": False, "gate": gate, "attempt": attempts + 1, "max_attempts": config["max_attempts"]}
    label = config["gates"].get(gate, gate)
    if gate is None:
        result["reason"] = "어느 게이트가 실패했는지 기록이 없습니다"
    elif gate not in config["remediable_gates"]:
        result["reason"] = f"{label} 실패는 자동 수정 대상이 아닙니다. 사람이 처리해야 합니다"
    elif attempts >= config["max_attempts"]:
        result["reason"] = f"이 PR 의 자동 수정 시도 한도({config['max_attempts']}회)에 도달했습니다"
    else:
        result["remediate"] = True
        result["reason"] = f"{label} 실패를 자동 수정합니다 ({attempts + 1}/{config['max_attempts']}회차)"
    result["gate_label"] = label
    return result


def evidence(findings_dir, gate, limit):
    """The failing gate's log, cut to its tail. It is output of untrusted code; callers pass it as data."""
    path = os.path.join(findings_dir, f"gate-{gate}.log")
    if not os.path.isfile(path):
        return ""
    with open(path, encoding="utf-8", errors="replace") as f:
        text = f.read()
    # ANSI colour codes and other control characters carry nothing the agent needs.
    text = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", text)
    text = "".join(ch for ch in text if ch in "\n\t" or ord(ch) >= 32)
    return text if len(text) <= limit else "[... 앞부분 생략 ...]\n" + text[-limit:]


def parse_patch(text):
    """Files a `git diff` touches, with the lines it adds and removes."""
    files, current = [], None
    for line in text.splitlines():
        if line.startswith("diff --git "):
            current = {"path": None, "old_path": None, "deleted": False, "binary": False, "renamed": False,
                       "quoted": '"' in line, "added": [], "removed": []}
            files.append(current)
        elif current is None:
            continue
        elif line.startswith("deleted file mode"):
            current["deleted"] = True
        elif line.startswith(("GIT binary patch", "Binary files ")):
            current["binary"] = True
        elif line.startswith(("rename from ", "copy from ")):
            current["renamed"] = True
            current["old_path"] = line.split(" ", 2)[2]
        elif line.startswith(("rename to ", "copy to ")):
            # A rename without content changes has no ---/+++ lines; this is its only destination.
            current["path"] = line.split(" ", 2)[2]
        elif line.startswith("--- "):
            if line.startswith("--- a/"):
                current["old_path"] = line[6:].rstrip("\t")
        elif line.startswith("+++ "):
            if line.startswith("+++ b/"):
                current["path"] = line[6:].rstrip("\t")
        elif line.startswith("+"):
            current["added"].append(line[1:])
        elif line.startswith("-"):
            current["removed"].append(line[1:])
    for f in files:
        f["path"] = f["path"] or f["old_path"]
    return files


def check_patch(text, config, rules):
    """Reasons the patch may not be pushed; an empty list means it may."""
    files = parse_patch(text)
    if not files:
        return ["에이전트가 변경을 만들지 않았습니다"]
    reasons = []

    def any_match(path, patterns):
        return path is not None and any(fnmatch.fnmatchcase(path, p) for p in patterns)

    for f in files:
        touched = [p for p in (f["path"], f["old_path"]) if p]
        if not touched:
            reasons.append("경로를 읽을 수 없는 변경이 있습니다")
        for path in dict.fromkeys(touched):
            if any_match(path, config["forbidden_paths"]):
                reasons.append(f"수정이 금지된 경로를 변경했습니다: {path}")
        # A fix has no need to move files, and a move can take a test out of the suite or carry
        # a file into a protected directory. Quoted paths (non-ASCII or special characters) are
        # not decoded here, so they cannot be checked against the path rules.
        if f["renamed"]:
            reasons.append(f"파일을 옮기거나 복사했습니다: {f['old_path']} → {f['path']}")
        if f["quoted"]:
            reasons.append("따옴표로 인용된 경로가 있어 검사할 수 없습니다")
        if f["binary"]:
            reasons.append(f"binary 변경이 있습니다: {f['path']}")
        if f["deleted"] and any_match(f["old_path"] or f["path"], rules.get("test_paths", [])):
            reasons.append(f"테스트 파일을 삭제했습니다: {f['old_path'] or f['path']}")
        if any_match(f["path"], rules.get("test_paths", [])) or any_match(f["old_path"], rules.get("test_paths", [])):
            # Removing a test passes a failing suite as surely as skipping it does.
            lost = sum(1 for l in f["removed"] if TEST_ANNOTATION.search(l)) - sum(
                1 for l in f["added"] if TEST_ANNOTATION.search(l)
            )
            if lost > 0 and not f["deleted"]:
                reasons.append(f"테스트 메서드를 {lost}개 제거했습니다: {f['path']}")
    changed = sum(len(f["added"]) + len(f["removed"]) for f in files)
    if changed > config["max_changed_lines"]:
        reasons.append(f"변경이 {changed}줄로 한도({config['max_changed_lines']}줄)를 넘습니다")
    for rule in rules.get("escalations", []):
        if rule["id"] not in config["rejected_escalations"]:
            continue
        pattern = re.compile(rule["added_line_regex"])
        hits = sorted({f["path"] for f in files for line in f["added"] if pattern.search(line)})
        if hits:
            reasons.append(f"{rule['description']}: {', '.join(hits)}")
    return reasons


def clean_summary(text, limit=1500):
    """The agent's summary goes into a commit message: plain text, no trailer look-alikes."""
    lines = []
    for line in str(text).replace("\r", "").split("\n"):
        line = "".join(ch for ch in line if ch == "\t" or ord(ch) >= 32).rstrip()
        # A line shaped like `Key: value` at the end of a message is read as a trailer.
        if re.match(r"^[A-Za-z][A-Za-z0-9-]*:", line):
            line = "> " + line
        lines.append(line)
    body = "\n".join(lines).strip()
    return body if len(body) <= limit else body[:limit].rstrip() + " ..."


def commit_message(plan_result, config, requested_by, summary, standards_version):
    subject = f"자동 수정: {plan_result['gate_label']} 실패 ({plan_result['attempt']}/{plan_result['max_attempts']}회차)"
    body = clean_summary(summary) or "결정적 게이트 실패를 수정 에이전트가 고쳤습니다."
    trailers = [
        f"Agent: {config['agent']}",
        f"Agent-Model: {config['model']}",
        f"Requested-By: {requested_by}",
    ]
    if standards_version:
        trailers.append(f"Standards-Version: {standards_version}")
    return f"{subject}\n\n{body}\n\n" + "\n".join(trailers) + "\n"


def pr_commit_trailers(repo, base, head):
    def git(*args):
        return subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True, text=True).stdout

    shas = git("log", "--format=%H", f"{base}..{head}").split()
    return [git("log", "-1", "--format=%(trailers:only,unfold)", sha) for sha in shas]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("plan")
    p.add_argument("--repo", default=".")
    p.add_argument("--base", required=True)
    p.add_argument("--head", required=True)
    p.add_argument("--findings", required=True)
    p.add_argument("--output", required=True)
    c = sub.add_parser("check")
    c.add_argument("--patch", required=True)
    c.add_argument("--output", required=True)
    m = sub.add_parser("message")
    m.add_argument("--plan", required=True)
    m.add_argument("--requested-by", required=True)
    m.add_argument("--summary")
    args = parser.parse_args()
    config = load("remediation/remediation.json")

    if args.command == "plan":
        status = {}
        status_file = os.path.join(args.findings, "gate-status.json")
        if os.path.isfile(status_file):
            with open(status_file, encoding="utf-8") as f:
                status = json.load(f)
        attempts = count_attempts(pr_commit_trailers(args.repo, args.base, args.head), config["agent"])
        result = plan(status, attempts, config)
        if result["remediate"]:
            result["evidence"] = evidence(args.findings, result["gate"], config["max_evidence_chars"])
    elif args.command == "check":
        with open(args.patch, encoding="utf-8", errors="replace") as f:
            reasons = check_patch(f.read(), config, load("tiers.json"))
        result = {"accepted": not reasons, "reasons": reasons}
    else:
        with open(args.plan, encoding="utf-8") as f:
            plan_result = json.load(f)
        summary = ""
        if args.summary and os.path.isfile(args.summary):
            with open(args.summary, encoding="utf-8", errors="replace") as f:
                summary = f.read()
        with open(os.path.join(HERE, "..", "standards", "VERSION"), encoding="utf-8") as f:
            version = f.read().strip()
        sys.stdout.write(commit_message(plan_result, config, args.requested_by, summary, version))
        return

    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    print(json.dumps({k: v for k, v in result.items() if k != "evidence"}, ensure_ascii=False))


if __name__ == "__main__":
    main()
