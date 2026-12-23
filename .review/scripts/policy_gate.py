#!/usr/bin/env python3
"""Evaluate the merge policy on a change's risk tier, size and verified findings.

The policy is Open Policy Agent Rego in .review/policy. This script only assembles the input
document, runs `opa eval` and records the decision; it makes no judgment of its own.

Usage:
  policy_gate.py evaluate --repo <checkout> --base <sha> --head <sha> --tier-file tier.json
                          --gates-result success --policy <dir> --output <dir> [--verified <dir>]
  policy_gate.py enforce --gate <dir>/gate.json     (exit 1 when the gate blocks and enforcement is on)
"""

import argparse
import json
import os
import subprocess
import sys

import provenance


def git(repo, *args):
    return subprocess.run(["git", "-C", repo, *args], check=True, capture_output=True, text=True).stdout


def change_size(repo, base, head):
    added = deleted = files = 0
    # --text: count every file as text, so a change cannot hide lines by marking files binary.
    for line in git(repo, "diff", "--numstat", "--no-renames", "--text", base, head).splitlines():
        a, d, _ = line.split("\t", 2)
        files += 1
        added += int(a) if a.isdigit() else 0  # binary files report "-"
        deleted += int(d) if d.isdigit() else 0
    return {"files": files, "lines_added": added, "lines_deleted": deleted}


def load_findings(verified_dir):
    """Return (review_agents_ran, findings, missing_review_agents) from the verification job's output."""
    report_path = os.path.join(verified_dir or "", "report.json")
    if not verified_dir or not os.path.isfile(report_path):
        return False, [], []
    with open(report_path, encoding="utf-8") as f:
        report = json.load(f)
    with open(os.path.join(verified_dir, "verified.sarif"), encoding="utf-8") as f:
        results = [r for run in json.load(f)["runs"] for r in run["results"]]
    findings = []
    for r in results:
        props = r["properties"]
        location = r["locations"][0]["physicalLocation"]
        findings.append(
            {
                "review_agent": props["review_agent"],
                "severity": props["severity"],
                "origin": props["origin"],
                "status": props["verification"]["status"],
                "file": location["artifactLocation"]["uri"],
                "line": location["region"]["startLine"],
                "title": r["message"]["text"],
            }
        )
    if "missing_review_agents" not in report:  # an unknown report must not read as a complete review
        raise SystemExit("report.json does not say which review agents are missing; it is not in this version's format")
    return True, findings, report["missing_review_agents"]


def load_json(path):
    if not path or not os.path.isfile(path):
        return None
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def standards_version(policy_dir):
    """Version of the standards that ship next to the policy (.review/standards/VERSION)."""
    path = os.path.join(policy_dir, "..", "standards", "VERSION")
    if not os.path.isfile(path):
        return ""
    with open(path, encoding="utf-8") as f:
        return f.read().strip()


def build_input(args):
    # Without a tier there is nothing to scale the policy by; the policy denies an unknown tier.
    tier = {"tier": "UNKNOWN"}
    if os.path.isfile(args.tier_file):
        with open(args.tier_file, encoding="utf-8") as f:
            tier = json.load(f)
    review_agents_ran, findings, missing_review_agents = load_findings(args.verified)
    return {
        "tier": tier["tier"],
        "tier_reasons": tier.get("reasons", []),
        "base": args.base,
        "head": args.head,
        "gates_result": args.gates_result,
        "review_agents_ran": review_agents_ran,
        "missing_review_agents": missing_review_agents,
        "change": change_size(args.repo, args.base, args.head),
        "provenance": provenance.read(args.repo, args.base, args.head),
        "test_only": bool(tier.get("test_only")),
        "test_admission": load_json(args.admission),
        "findings": findings,
    }


def evaluate(args):
    os.makedirs(args.output, exist_ok=True)
    policy_input = build_input(args)
    input_path = os.path.join(args.output, "input.json")
    with open(input_path, "w", encoding="utf-8") as f:
        json.dump(policy_input, f, indent=2)

    out = subprocess.run(
        ["opa", "eval", "--format", "json", "--data", args.policy, "--input", input_path, "data.review"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    review = json.loads(out)["result"][0]["expressions"][0]["value"]
    gate = {
        "decision": review["gate"]["decision"],
        "enforce": review.get("enforce", True),
        "policy_version": review.get("version", ""),
        "standards_version": standards_version(args.policy),
        "provenance": policy_input["provenance"],
        "test_admission": policy_input["test_admission"],
        "base": args.base,
        "head": args.head,
    }
    with open(os.path.join(args.output, "gate.json"), "w", encoding="utf-8") as f:
        json.dump(gate, f, indent=2, ensure_ascii=False)
    print(json.dumps(gate, indent=2, ensure_ascii=False))
    return 0


def enforce(args):
    with open(args.gate, encoding="utf-8") as f:
        gate = json.load(f)
    decision = gate["decision"]
    if decision["allow"]:
        print("정책 게이트 통과")
        return 0
    for message in decision["deny"]:
        print(f"::error::{message}")
    if not gate.get("enforce", True):
        print("권고 모드: 차단 사유가 있지만 머지를 막지 않습니다")
        return 0
    return 1


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    e = sub.add_parser("evaluate")
    e.add_argument("--repo", required=True)
    e.add_argument("--base", required=True)
    e.add_argument("--head", required=True)
    e.add_argument("--tier-file", required=True)
    e.add_argument("--gates-result", required=True)
    e.add_argument("--policy", required=True)
    e.add_argument("--output", required=True)
    e.add_argument("--verified")
    e.add_argument("--admission", help="admission.json from the test admission job, if it ran")
    f = sub.add_parser("enforce")
    f.add_argument("--gate", required=True)
    args = parser.parse_args()
    return evaluate(args) if args.command == "evaluate" else enforce(args)


if __name__ == "__main__":
    sys.exit(main())
