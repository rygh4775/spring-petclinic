package review.gate_test

import rego.v1

import data.review.gate

base := {
	"tier": "T2",
	"gates_result": "success",
	"review_agents_ran": true,
	"missing_review_agents": [],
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

test_clean_t1_is_fast_pathed_without_review_agents if {
	d := gate.decision with input as object.union(base, {"tier": "T1", "review_agents_ran": false})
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

test_review_agents_not_run_blocks_t2_and_t3 if {
	t2 := gate.decision with input as object.union(base, {"review_agents_ran": false})
	not t2.allow
	t3 := gate.decision with input as object.union(base, {"tier": "T3", "review_agents_ran": false})
	not t3.allow
}

test_missing_review_agent_blocks if {
	d := gate.decision with input as object.union(base, {"missing_review_agents": ["security"]})
	not d.allow
}

test_input_without_the_missing_list_blocks if {
	d := gate.decision with input as object.remove(base, ["missing_review_agents"])
	not d.allow
	n := gate.decision with input as object.union(base, {"missing_review_agents": null})
	not n.allow
}

test_failed_gates_block_even_t1 if {
	d := gate.decision with input as object.union(base, {"tier": "T1", "review_agents_ran": false, "gates_result": "failure"})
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
		"review_agents_ran": false,
		"findings": [finding("minor", "introduced", "verified")],
	})
	d.allow
	not d.fast_path
}

test_agent_commit_without_provenance_blocks_every_tier if {
	p := {"provenance": {"agent_authored": true, "complete": false, "incomplete_commits": [{"sha": "abc", "missing": ["Agent-Model"]}]}}
	t2 := gate.decision with input as object.union(base, p)
	not t2.allow
	t1 := gate.decision with input as object.union(base, object.union(p, {"tier": "T1", "review_agents_ran": false}))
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

agent_tests := {
	"test_only": true,
	"provenance": {"agent_authored": true, "complete": true, "incomplete_commits": []},
}

test_generated_tests_without_admission_result_block if {
	d := gate.decision with input as object.union(base, agent_tests)
	not d.allow
}

# policy_gate.py writes `"test_admission": null` when the artifact is missing.
test_generated_tests_with_null_admission_block if {
	d := gate.decision with input as object.union(base, object.union(agent_tests, {"test_admission": null}))
	not d.allow
	count(d.deny) == 1
}

test_generated_tests_with_incomplete_admission_block if {
	d := gate.decision with input as object.union(base, object.union(agent_tests, {"test_admission": {"reasons": []}}))
	not d.allow
}

test_rejected_admission_blocks_whatever_its_reasons_are if {
	every reasons in [null, [], "x", [1], {"a": 1}] {
		a := {"test_admission": {"admitted": false, "reasons": reasons}}
		d := gate.decision with input as object.union(base, object.union(agent_tests, a))
		not d.allow
		count(d.deny) == 1
	}
	d := gate.decision with input as object.union(base, object.union(agent_tests, {"test_admission": {"admitted": false}}))
	not d.allow
}

test_generated_tests_that_do_not_improve_coverage_block if {
	a := {"test_admission": {"admitted": false, "reasons": ["커버리지가 개선되지 않았습니다"], "delta": {"line": 0, "branch": 0}}}
	d := gate.decision with input as object.union(base, object.union(agent_tests, a))
	not d.allow
}

test_admitted_generated_tests_pass_with_a_note if {
	a := {"test_admission": {"admitted": true, "reasons": [], "delta": {"line": 4, "branch": 1}}}
	d := gate.decision with input as object.union(base, object.union(agent_tests, a))
	d.allow
	count(d.warn) == 1
}

test_human_written_tests_need_no_admission if {
	p := {"test_only": true, "provenance": {"agent_authored": false, "complete": true, "incomplete_commits": []}}
	d := gate.decision with input as object.union(base, p)
	d.allow
}
