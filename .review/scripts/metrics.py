#!/usr/bin/env python3
"""Turn one pipeline run's outputs into records Amazon Athena can query.

The findings store keeps each run's files as indented JSON, which Athena cannot read. This writes
the same facts as one JSON object per line, in three files:

  runs.json           one line: the policy decision, tier, change size, provenance and counts
  review_agents.json  one line per review agent: model, token usage, findings reported
  findings.json       one line per finding: review agent, severity, origin and its verification, without the model's text

Usage: metrics.py --gate <dir with gate.json and input.json> [--verified <dir with verified.sarif
                  and report.json>] --commit <pr head sha> --run <run id>-<attempt>
                  [--pr <number>] [--recorded-at <ISO time>] --output <dir>
Tables and queries over these records are in .review/metrics/.
"""

import argparse
import datetime
import json
import os


def read_json(path):
    if path and os.path.isfile(path):
        try:
            with open(path, encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError) as e:  # a truncated file is reported and counts as missing: the run keeps its record
            print(f"::warning::metrics: {os.path.basename(path)} could not be read ({type(e).__name__}), so its facts are missing")
    return None


def old_name(key, value):
    """The same value under the name the existing tables read. Removed once they are recreated with the new columns."""
    return {key: value}


def finding_record(result, status=None):
    props = result.get("properties", {})
    verification = props.get("verification", {})
    location = ((result.get("locations") or [{}])[0]).get("physicalLocation", {})
    return {
        "review_agent": props.get("review_agent"),
        "model": props.get("model"),
        "severity": props.get("severity"),
        "origin": props.get("origin"),
        # verified | needs_human | rejected | discarded
        "status": status or verification.get("status"),
        "verdict": verification.get("verdict"),
        "confidence": verification.get("confidence"),
        "judge_model": verification.get("judge_model"),
        "file": location.get("artifactLocation", {}).get("uri"),
        "line": location.get("region", {}).get("startLine"),
        "also_reported_by": [other.get("review_agent") for other in props.get("also_reported_by", [])],
        **old_name("seat", props.get("review_agent")),
    }


def build(gate, gate_input, report, verified, key):
    """(run record, review agent records, finding records) for one run. `key` identifies the run."""
    gate, gate_input, report = gate or {}, gate_input or {}, report or {}
    decision = gate.get("decision") or {}
    provenance = gate.get("provenance") or gate_input.get("provenance") or {}
    change = gate_input.get("change") or {}
    counts = report.get("counts") or {}
    admission = gate.get("test_admission") or gate_input.get("test_admission")
    summary = decision.get("summary") or {}

    if report and "review_agents" not in report:
        print("::warning::metrics: report.json is not in this version's format, so the review agent records are missing")
    findings = []
    for run in (verified or {}).get("runs", []):
        findings += [finding_record(result) for result in run.get("results", [])]
    findings += [finding_record(result, "rejected") for result in report.get("rejected", [])]
    findings += [finding_record(result, "discarded") for result in report.get("discarded", [])]
    findings = [{**key, "tier": decision.get("tier") or gate_input.get("tier"), **f} for f in findings]

    review_agents = []
    for review_agent in report.get("review_agents", []):
        name, usage = review_agent.get("review_agent"), review_agent.get("usage") or {}
        # A finding several review agents reported is kept once, under one of them, and lists the others.
        own = [f for f in findings if f["review_agent"] == name or name in f["also_reported_by"]]
        review_agents.append({
            **key,
            "review_agent": name,
            **old_name("seat", name),
            "model": review_agent.get("model"),
            "author_family": review_agent.get("author_family"),
            "input_tokens": usage.get("inputTokens", 0) + usage.get("cacheReadInputTokens", 0)
            + usage.get("cacheWriteInputTokens", 0),
            "output_tokens": usage.get("outputTokens", 0),
            "reported": len(own),
            "accepted": sum(1 for f in own if f["status"] == "verified"),
            "needs_human": sum(1 for f in own if f["status"] == "needs_human"),
            "rejected": sum(1 for f in own if f["status"] in ("rejected", "discarded")),
        })

    run = {
        **key,
        "base": gate.get("base") or gate_input.get("base"),
        "merge_commit": gate.get("head") or gate_input.get("head"),
        "tier": decision.get("tier") or gate_input.get("tier"),
        "allowed": decision.get("allow"),
        "enforced": gate.get("enforce"),
        "fast_path": decision.get("fast_path"),
        "required_approvals": decision.get("required_approvals"),
        "deny": decision.get("deny") or [],
        "warn": decision.get("warn") or [],
        "policy_version": gate.get("policy_version"),
        "standards_version": gate.get("standards_version"),
        "gates_result": gate_input.get("gates_result"),
        "panel_ran": gate_input.get("panel_ran"),
        "missing_review_agents": gate_input.get("missing_review_agents") or [],
        **old_name("missing_seats", gate_input.get("missing_review_agents") or []),
        "test_only": gate_input.get("test_only"),
        "test_admitted": admission.get("admitted") if isinstance(admission, dict) else None,
        "files_changed": change.get("files"),
        "lines_added": change.get("lines_added"),
        "lines_deleted": change.get("lines_deleted"),
        "changed_lines": decision.get("changed_lines"),
        "agent_authored": provenance.get("agent_authored"),
        "provenance_complete": provenance.get("complete"),
        "agents": provenance.get("agents") or [],
        "author_models": provenance.get("models") or [],
        "important": summary.get("important"),
        "minor": summary.get("minor"),
        "needs_human": summary.get("needs_human"),
        "reported": counts.get("reported"),
        "grouped_duplicates": counts.get("grouped_duplicates"),
        "rejected_by_judge": counts.get("rejected_by_judge"),
        "discarded_unanchored": counts.get("discarded_unanchored"),
    }
    return run, review_agents, findings


def write_lines(path, records):
    """One compact JSON object per line. An empty list leaves no file: Athena reads none as no rows."""
    if not records:
        if os.path.exists(path):
            os.remove(path)
        return
    with open(path, "w", encoding="utf-8") as f:
        for record in records:
            f.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--gate", required=True)
    parser.add_argument("--verified")
    parser.add_argument("--commit", required=True)
    parser.add_argument("--run", required=True)
    parser.add_argument("--pr", type=int)
    parser.add_argument("--recorded-at")
    parser.add_argument("--output", required=True)
    args = parser.parse_args()

    recorded = args.recorded_at or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    key = {"commit_sha": args.commit, "run_id": args.run, "pr": args.pr, "recorded_at": recorded}
    run, review_agents, findings = build(
        read_json(os.path.join(args.gate, "gate.json")),
        read_json(os.path.join(args.gate, "input.json")),
        read_json(os.path.join(args.verified, "report.json")) if args.verified else None,
        read_json(os.path.join(args.verified, "verified.sarif")) if args.verified else None,
        key,
    )
    os.makedirs(args.output, exist_ok=True)
    write_lines(os.path.join(args.output, "runs.json"), [run])
    write_lines(os.path.join(args.output, "review_agents.json"), review_agents)
    # Until the workflow uploads review_agents.json, it looks for the file under the old name.
    write_lines(os.path.join(args.output, "seats.json"), review_agents)
    write_lines(os.path.join(args.output, "findings.json"), findings)
    print(f"run 1, review_agents {len(review_agents)}, findings {len(findings)}")


if __name__ == "__main__":
    main()
