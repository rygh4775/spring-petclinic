package review.gate_test

import rego.v1

import data.review.gate

base := {
	"tier": "T2",
	"gates_result": "success",
	"panel_ran": true,
	"missing_seats": [],
	"change": {"lines_added": 20, "lines_deleted": 5},
	"findings": [],
}

finding(severity, origin, status) := {"severity": severity, "origin": origin, "status": status, "file": "A.java", "line": 1}

test_clean_t2_is_allowed_but_not_fast_pathed if {
	d := gate.decision with input as base
	d.allow
	not d.fast_path
	d.required_approvals == 1
}

test_clean_t1_is_fast_pathed_without_panel if {
	d := gate.decision with input as object.union(base, {"tier": "T1", "panel_ran": false})
	d.allow
	d.fast_path
}

test_introduced_important_finding_blocks if {
	d := gate.decision with input as object.union(base, {"findings": [finding("important", "introduced", "verified")]})
	not d.allow
	count(d.deny) == 1
	d.summary.important == 1
}

test_pre_existing_important_finding_warns_only if {
	d := gate.decision with input as object.union(base, {"findings": [finding("important", "pre_existing", "verified")]})
	d.allow
	count(d.warn) == 1
}

test_minor_and_needs_human_findings_do_not_block if {
	d := gate.decision with input as object.union(base, {"findings": [
		finding("minor", "introduced", "verified"),
		finding("important", "introduced", "needs_human"),
	]})
	d.allow
	count(d.warn) == 2
}

test_oversized_change_blocks_by_tier if {
	big := {"change": {"lines_added": 450, "lines_deleted": 0}}
	t2 := gate.decision with input as object.union(base, big)
	t2.allow
	t3 := gate.decision with input as object.union(base, object.union(big, {"tier": "T3"}))
	not t3.allow
}

test_missing_panel_blocks_t2_and_t3 if {
	t2 := gate.decision with input as object.union(base, {"panel_ran": false})
	not t2.allow
	t3 := gate.decision with input as object.union(base, {"tier": "T3", "panel_ran": false})
	not t3.allow
}

test_missing_seat_blocks if {
	d := gate.decision with input as object.union(base, {"missing_seats": ["security"]})
	not d.allow
}

test_failed_gates_block_even_t1 if {
	d := gate.decision with input as object.union(base, {"tier": "T1", "panel_ran": false, "gates_result": "failure"})
	not d.allow
	not d.fast_path
}

test_t3_requires_two_approvals if {
	d := gate.decision with input as object.union(base, {"tier": "T3"})
	d.required_approvals == 2
}

test_unknown_tier_blocks if {
	d := gate.decision with input as object.union(base, {"tier": "T9"})
	not d.allow
}

test_findings_never_fast_path if {
	d := gate.decision with input as object.union(base, {
		"tier": "T1",
		"panel_ran": false,
		"findings": [finding("minor", "introduced", "verified")],
	})
	d.allow
	not d.fast_path
}

test_agent_commit_without_provenance_blocks_every_tier if {
	p := {"provenance": {"agent_authored": true, "complete": false, "incomplete_commits": [{"sha": "abc", "missing": ["Agent-Model"]}]}}
	t2 := gate.decision with input as object.union(base, p)
	not t2.allow
	t1 := gate.decision with input as object.union(base, object.union(p, {"tier": "T1", "panel_ran": false}))
	not t1.allow
}

test_agent_commit_with_provenance_is_allowed if {
	p := {"provenance": {"agent_authored": true, "complete": true, "incomplete_commits": []}}
	d := gate.decision with input as object.union(base, p)
	d.allow
}

test_human_commits_need_no_provenance if {
	p := {"provenance": {"agent_authored": false, "complete": true, "incomplete_commits": []}}
	d := gate.decision with input as object.union(base, p)
	d.allow
}
