#!/usr/bin/env python3
"""Assign a risk tier (T1/T2/T3) to a change from what it touches.

The tier is derived only from the diff between two commits and the rules in
.review/tiers.json, never from anything the author declares. The rules are read
from the base commit so a change cannot lower its own tier by editing them.

Usage: risk_tier.py --base <sha> --head <sha> [--output tier.json]
"""

import argparse
import fnmatch
import json
import re
import subprocess
import sys

RULES_PATH = ".review/tiers.json"
TIERS = ["T1", "T2", "T3"]


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def load_rules(base, rules_file=None):
    """Rules come from the base commit; fall back to the working tree only when
    the base has none (the change that introduces the pipeline)."""
    if rules_file:
        with open(rules_file, encoding="utf-8") as f:
            return json.load(f), rules_file
    try:
        return json.loads(git("show", f"{base}:{RULES_PATH}")), f"{base}:{RULES_PATH}"
    except subprocess.CalledProcessError:
        with open(RULES_PATH, encoding="utf-8") as f:
            return json.load(f), f"{RULES_PATH} (working tree; not present at base)"


def changed_files(base, head):
    """Return [(status, path)] with renames reported as a delete plus an add."""
    fields = git("diff", "--name-status", "--no-renames", "-z", base, head).split("\0")
    return [(fields[i][0], fields[i + 1]) for i in range(0, len(fields) - 1, 2)]


def added_lines(base, head):
    """Return [(path, text)] for every line the change adds."""
    out = git("-c", "core.quotePath=false", "diff", "--no-renames", "--unified=0", base, head)
    path, lines = None, []
    for line in out.splitlines():
        if line.startswith("+++ "):
            path = line[6:].rstrip("\t") if line.startswith("+++ b/") else None
        elif line.startswith("+") and not line.startswith("+++") and path:
            lines.append((path, line[1:]))
    return lines


def matches(path, patterns):
    return any(fnmatch.fnmatchcase(path, p) for p in patterns)


def classify(files, added, rules):
    """Pure tiering logic: (files, added lines, rules) -> result dict."""
    reasons = []
    paths = [p for _, p in files]
    t3_hits = [p for p in paths if matches(p, rules["t3_paths"])]
    if not paths:
        base_tier = 0
        reasons.append("변경된 파일 없음")
    elif t3_hits:
        base_tier = 2
        reasons.append("중요 경로 변경: " + ", ".join(sorted(t3_hits)[:10]))
    elif all(matches(p, rules["t1_paths"]) for p in paths):
        base_tier = 0
        reasons.append("문서 또는 저장소 메타데이터만 변경")
    else:
        base_tier = 1
        reasons.append("일반 변경")

    escalations = []
    deleted_tests = [p for s, p in files if s == "D" and matches(p, rules.get("test_paths", []))]
    if deleted_tests:
        escalations.append(
            {"id": "test-removed", "description": "테스트 파일 삭제", "evidence": sorted(deleted_tests)[:10]}
        )
    for rule in rules.get("escalations", []):
        # The rules file quotes these patterns as data; it is already T3 by path.
        regex = re.compile(rule["added_line_regex"])
        hits = sorted({p for p, text in added if p != RULES_PATH and regex.search(text)})
        if hits:
            escalations.append({"id": rule["id"], "description": rule["description"], "evidence": hits[:10]})

    tier = min(base_tier + len(escalations), 2)
    for e in escalations:
        reasons.append(f"티어 상향: {e['description']} ({', '.join(e['evidence'])})")
    test_only = bool(paths) and all(
        status in ("A", "M") and matches(path, rules.get("test_paths", [])) for status, path in files
    )
    return {
        "tier": TIERS[tier],
        "test_only": test_only,
        "base_tier": TIERS[base_tier],
        "escalations": escalations,
        "reasons": reasons,
        "files_changed": len(paths),
        "lines_added": len(added),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--rules", help="Rules file to use instead of the one at the base commit")
    parser.add_argument("--output", help="Write the result as JSON to this file")
    args = parser.parse_args()

    rules, source = load_rules(args.base, args.rules)
    result = classify(changed_files(args.base, args.head), added_lines(args.base, args.head), rules)
    result.update({"base": args.base, "head": args.head, "rules_source": source})

    text = json.dumps(result, indent=2)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(text + "\n")
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
