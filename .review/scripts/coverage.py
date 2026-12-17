#!/usr/bin/env python3
"""Decide whether a test-only change may join the regression suite.

Tests an agent generates against existing code are admitted like untrusted contributions:
they must build, pass on every one of several repeated runs, and measurably improve the
suite. Improvement here is a JaCoCo coverage delta against the base branch. This filter
cannot tell whether the asserted behaviour is correct; that judgment stays with a person.

Usage:
  coverage.py read <jacoco.xml>
  coverage.py admit --base <jacoco.xml> --head <jacoco.xml> [<jacoco.xml> ...]
                    --runs-passed N --runs-total N --output admission.json
"""

import argparse
import json
import sys
import xml.etree.ElementTree as ET

COUNTERS = ("LINE", "BRANCH")


def read(path):
    """Report-level covered and missed counts from a JaCoCo XML report."""
    root = ET.parse(path).getroot()
    result = {}
    for counter in root.findall("counter"):
        kind = counter.get("type")
        if kind in COUNTERS:
            result[kind.lower()] = {"covered": int(counter.get("covered")), "missed": int(counter.get("missed"))}
    missing = [c.lower() for c in COUNTERS if c.lower() not in result]
    if missing:
        raise ValueError(f"{path} has no report-level {', '.join(missing)} counter")
    return result


def admit(base, heads, runs_passed, runs_total):
    """Pure decision: coverage of the base, coverage of each head run, and how many runs passed."""
    reasons = []
    reliable = runs_total > 0 and runs_passed == runs_total
    if not reliable:
        reasons.append(f"반복 실행 {runs_total}회 중 {runs_passed}회만 통과했습니다")
    # Judge on the weakest run, so a test that only sometimes reaches new code does not count.
    line = min((h["line"]["covered"] for h in heads), default=0)
    branch = min((h["branch"]["covered"] for h in heads), default=0)
    delta = {"line": line - base["line"]["covered"], "branch": branch - base["branch"]["covered"]}
    improved = delta["line"] > 0 or delta["branch"] > 0
    if not heads:
        reasons.append("커버리지 보고서가 없습니다")
    elif not improved:
        reasons.append(
            f"커버리지가 개선되지 않았습니다 (line {delta['line']:+d}, branch {delta['branch']:+d})"
        )
    return {
        "admitted": reliable and improved,
        "reliable": reliable,
        "improved": improved,
        "runs_passed": runs_passed,
        "runs_total": runs_total,
        "base": base,
        "head": {"line_covered": line, "branch_covered": branch},
        "delta": delta,
        "reasons": reasons,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    r = sub.add_parser("read")
    r.add_argument("report")
    a = sub.add_parser("admit")
    a.add_argument("--base", required=True)
    a.add_argument("--head", nargs="*", default=[])
    a.add_argument("--runs-passed", type=int, required=True)
    a.add_argument("--runs-total", type=int, required=True)
    a.add_argument("--output", required=True)
    args = parser.parse_args()

    if args.command == "read":
        print(json.dumps(read(args.report), indent=2))
        return 0
    result = admit(read(args.base), [read(h) for h in args.head], args.runs_passed, args.runs_total)
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
