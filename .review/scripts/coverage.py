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
from xml.parsers import expat

COUNTERS = ("LINE", "BRANCH")


def read(path):
    """Report-level covered and missed counts from a JaCoCo XML report.

    The head report is written by the build of the change under review, so it is untrusted.
    Entity declarations are refused (no entity expansion, no external entities); JaCoCo's own
    DOCTYPE line declares none.
    """
    result = {}
    depth = 0

    def start(name, attrs):
        nonlocal depth
        depth += 1
        # Report-level counters are direct children of the root element.
        if depth == 2 and name == "counter" and attrs.get("type") in COUNTERS:
            result[attrs["type"].lower()] = {"covered": int(attrs["covered"]), "missed": int(attrs["missed"])}

    def end(_name):
        nonlocal depth
        depth -= 1

    def refuse_entity(*_args):
        raise ValueError(f"{path} declares an XML entity")

    parser = expat.ParserCreate()
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.EntityDeclHandler = refuse_entity
    try:
        with open(path, "rb") as handle:
            parser.ParseFile(handle)
    except (expat.ExpatError, KeyError) as error:
        raise ValueError(f"{path} is not a readable JaCoCo report: {error}") from error
    missing = [c.lower() for c in COUNTERS if c.lower() not in result]
    if missing:
        raise ValueError(f"{path} has no report-level {', '.join(missing)} counter")
    return result


def admit(base, heads, runs_passed, runs_total):
    """Pure decision: coverage of the base, coverage of each head run, and how many runs passed."""
    reasons = []
    all_passed = runs_total > 0 and runs_passed == runs_total
    if not all_passed:
        reasons.append(f"반복 실행 {runs_total}회 중 {runs_passed}회만 통과했습니다")
    # Every run must be backed by its own report, or the weakest run is not known.
    all_reported = len(heads) == runs_total
    if heads and not all_reported:
        reasons.append(f"반복 실행 {runs_total}회에 커버리지 보고서가 {len(heads)}개입니다")
    reliable = all_passed and all_reported
    # Judge on the weakest run, so a test that only sometimes reaches new code does not count.
    line = min((h["line"]["covered"] for h in heads), default=0)
    branch = min((h["branch"]["covered"] for h in heads), default=0)
    delta = {"line": line - base["line"]["covered"], "branch": branch - base["branch"]["covered"]}
    # One measure has to rise and neither may fall: more lines reached must not hide lost branches.
    regressed = delta["line"] < 0 or delta["branch"] < 0
    improved = not regressed and (delta["line"] > 0 or delta["branch"] > 0)
    if not heads:
        reasons.append("커버리지 보고서가 없습니다")
    elif regressed:
        reasons.append(f"커버리지가 줄었습니다 (line {delta['line']:+d}, branch {delta['branch']:+d})")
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
