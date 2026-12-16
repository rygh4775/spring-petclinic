#!/usr/bin/env python3
"""Report the findings a change introduced: those in the head SARIF that are not in the base SARIF.

Findings are matched on (rule, file, message) and counted, not on line numbers,
so a finding that merely moved is still treated as pre-existing. The trade-off: a change that
removes one finding and adds another with the same rule, file and message is not reported.

Usage: sarif_new.py <base.sarif> <head.sarif> [--output new.sarif]
Exit status is 1 when the change introduced at least one finding.
"""

import argparse
import collections
import copy
import json
import sys


def finding_key(result):
    locations = result.get("locations") or [{}]
    uri = locations[0].get("physicalLocation", {}).get("artifactLocation", {}).get("uri", "")
    message = " ".join(result.get("message", {}).get("text", "").split())
    return (result.get("ruleId", ""), uri, message)


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def results_of(sarif):
    return [r for run in sarif.get("runs", []) for r in run.get("results", [])]


def new_findings(base, head):
    """Return a copy of the head SARIF holding only the results absent from base."""
    remaining = collections.Counter(finding_key(r) for r in results_of(base))
    out = copy.deepcopy(head)
    for run in out.get("runs", []):
        kept = []
        for result in run.get("results", []):
            key = finding_key(result)
            if remaining[key] > 0:
                remaining[key] -= 1
            else:
                kept.append(result)
        run["results"] = kept
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("base")
    parser.add_argument("head")
    parser.add_argument("--output", help="Write the introduced findings as SARIF to this file")
    args = parser.parse_args()

    base, head = load(args.base), load(args.head)
    new = new_findings(base, head)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(new, f, indent=2)

    introduced = results_of(new)
    print(f"{len(results_of(head))} finding(s) at head, {len(results_of(base))} at base, {len(introduced)} introduced")
    for result in introduced:
        rule, uri, message = finding_key(result)
        region = (result.get("locations") or [{}])[0].get("physicalLocation", {}).get("region", {})
        print(f"  {uri}:{region.get('startLine', '?')} [{rule}] {message[:200]}")
    return 1 if introduced else 0


if __name__ == "__main__":
    sys.exit(main())
