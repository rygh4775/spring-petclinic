#!/usr/bin/env python3
"""Deterministic parts of the remediation step for a failed deterministic gate.

The agent that writes the fix runs elsewhere and only returns a patch. Everything that decides
whether an attempt is made, and whether the patch may be pushed, is here and is not a judgment:

  plan     which gate failed, whether it is one the agent may repair, and whether the pull
           request still has attempts left
  check    whether a patch stays inside the limits (paths, size, no suppressions, no skipped
           or removed tests), judged on what Git makes of the patch, not on the patch text
  message  the commit message, with the provenance trailers

Usage:
  remediation.py plan --repo <checkout> --base <sha> --head <sha> --findings <dir> --output plan.json
  remediation.py check --repo <checkout> --head <pr head sha> --patch fix.patch --output check.json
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
import tempfile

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
    # The limit covers the scanner findings and the log together.
    findings = sarif_findings(findings_dir, gate)[: limit // 2]
    limit -= len(findings)
    if not os.path.isfile(path):
        return findings
    with open(path, "rb") as f:
        # Only the tail is used, so only the tail is read (4 bytes is the longest UTF-8 character).
        f.seek(0, os.SEEK_END)
        f.seek(max(0, f.tell() - 4 * limit - 4096))
        text = f.read().decode("utf-8", errors="replace")
    # ANSI colour codes and other control characters carry nothing the agent needs.
    text = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", text)
    text = "".join(ch for ch in text if ch in "\n\t" or ord(ch) >= 32)
    return findings + (text if len(text) <= limit else "[... 앞부분 생략 ...]\n" + text[-limit:])


SARIF_FILES = {"sast": ["semgrep.sarif"], "iac": ["trivy-iac.sarif"]}


def sarif_findings(findings_dir, gate, limit=30):
    """Rule, location and message of the scanner findings behind a failed gate, when it wrote any."""
    lines = []
    for name in SARIF_FILES.get(gate, []):
        try:
            with open(os.path.join(findings_dir, name), encoding="utf-8") as f:
                runs = json.load(f).get("runs", [])
        except (OSError, ValueError):
            continue
        for run in runs:
            for result in run.get("results", []):
                location = ((result.get("locations") or [{}])[0]).get("physicalLocation", {})
                uri = location.get("artifactLocation", {}).get("uri", "?")
                line = location.get("region", {}).get("startLine", "?")
                message = " ".join(str(result.get("message", {}).get("text", "")).split())[:300]
                lines.append(f"{result.get('ruleId', '?')} at {uri}:{line}: {message}")
    if not lines:
        return ""
    return "Scanner findings:\n" + "\n".join(lines[:limit]) + "\n\n"


class PatchError(Exception):
    pass


def parse_hunks(text):
    """Added and removed lines of one file's `git diff -U0`, read by the hunk headers' line counts
    so that file content which looks like a diff header is never taken for one."""
    added, removed = [], []
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        match = re.match(r"^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@", lines[i])
        i += 1
        if not match:
            continue
        old = int(match.group(1)) if match.group(1) is not None else 1
        new = int(match.group(2)) if match.group(2) is not None else 1
        while (old or new) and i < len(lines):
            line = lines[i]
            i += 1
            if line.startswith("\\"):  # "\ No newline at end of file"
                continue
            if old:
                removed.append(line[1:])
                old -= 1
            else:
                added.append(line[1:])
                new -= 1
    return added, removed


def applied_changes(repo, head, patch_file):
    """What the patch does to the head commit, as Git itself applies it.

    The patch text is never interpreted here: it is applied to a scratch index and the result is
    read back from Git (paths, file modes, line counts), which is also what gets pushed.
    Returns (tree id, [file]). Raises PatchError when Git cannot apply the patch.
    """
    with tempfile.TemporaryDirectory() as scratch:
        env = {**os.environ, "GIT_INDEX_FILE": os.path.join(scratch, "index")}

        def git(*args):
            # Paths read back from Git are passed on as literal names, never as glob pathspecs.
            done = subprocess.run(["git", "-C", repo, "--literal-pathspecs", "-c", "core.quotePath=false", *args], env=env,
                                  capture_output=True, text=True, errors="replace")
            if done.returncode != 0:
                raise PatchError(done.stderr.strip()[-400:] or f"git {args[0]} failed")
            return done.stdout

        git("read-tree", head)
        git("apply", "--cached", "--whitespace=nowarn", os.path.abspath(patch_file))
        tree = git("write-tree").strip()
        files = []
        raw = git("diff", "--raw", "--no-renames", "--no-abbrev", "-z", head, tree).split("\0")
        for meta, path in zip(raw[0::2], raw[1::2]):
            _, new_mode, _, _, status = meta.lstrip(":").split(" ")
            numstat = git("diff", "--numstat", "--no-renames", head, tree, "--", path)
            diff = git("diff", "--no-renames", "--unified=0", "--no-color", "--no-ext-diff", head, tree, "--", path)
            added, removed = parse_hunks(diff)
            files.append({"path": path, "status": status, "mode": new_mode, "binary": numstat.startswith("-\t"),
                          "added": added, "removed": removed})
    return tree, files


def check_changes(files, config, rules):
    """Reasons the change may not be pushed; an empty list means it may."""
    if not files:
        return ["에이전트가 변경을 만들지 않았습니다"]
    reasons = []

    def any_match(path, patterns):
        return any(fnmatch.fnmatchcase(path, p) for p in patterns)

    for f in files:
        path, is_test = f["path"], any_match(f["path"], rules.get("test_paths", []))
        if any_match(path, config["forbidden_paths"]):
            reasons.append(f"수정이 금지된 경로를 변경했습니다: {path}")
        if f["status"] not in ("A", "M", "D"):
            reasons.append(f"파일 종류를 바꿨습니다: {path}")
        if f["mode"] in ("120000", "160000"):
            reasons.append(f"symlink 또는 submodule 을 추가했습니다: {path}")
        if f["binary"]:
            reasons.append(f"binary 변경이 있습니다: {path}")
        if is_test and f["status"] == "D":
            # A moved file is a deletion here plus an addition elsewhere, so this also covers
            # moving a test out of the directories the build collects tests from.
            reasons.append(f"테스트 파일을 삭제하거나 옮겼습니다: {path}")
        elif is_test:
            # Removing a test passes a failing suite as surely as skipping it does.
            lost = sum(1 for l in f["removed"] if TEST_ANNOTATION.search(l)) - sum(
                1 for l in f["added"] if TEST_ANNOTATION.search(l)
            )
            if lost > 0:
                reasons.append(f"테스트 메서드를 {lost}개 제거했습니다: {path}")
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


def check_patch(repo, head, patch_file, config, rules):
    """(reasons, tree id). The tree id is what a push of this patch must produce."""
    try:
        tree, files = applied_changes(repo, head, patch_file)
    except PatchError as error:
        return [f"패치를 head 커밋에 적용할 수 없습니다: {error}"], None
    return check_changes(files, config, rules), tree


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
    c.add_argument("--repo", default=".")
    c.add_argument("--head", required=True)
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
        reasons, tree = check_patch(args.repo, args.head, args.patch, config, load("tiers.json"))
        result = {"accepted": not reasons, "reasons": reasons, "tree": tree}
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
