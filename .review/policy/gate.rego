# Merge policy for the gated review pipeline.
#
# The AI review agents never approve or block. They emit verified, structured findings, and
# this policy alone decides, from those findings, the risk tier and the size of the change.
# Limits live in data.json so the merge bar is changed by publishing a new policy version.
package review.gate

import rego.v1

tier := input.tier

# An unknown tier gets the strictest limits, and is denied below.
default limits := {"max_changed_lines": 0, "review_agents_required": true, "fast_path_allowed": false}

limits := data.review.limits[tier]

changed_lines := input.change.lines_added + input.change.lines_deleted

verified(severity) := [f |
	some f in input.findings
	f.status == "verified"
	f.severity == severity
]

blocking_findings := [f |
	some f in verified("important")
	f.origin == "introduced"
]

needs_human := [f |
	some f in input.findings
	f.status == "needs_human"
]

# --- deny: any message here blocks the merge ---------------------------------------------

deny contains msg if {
	not data.review.limits[tier]
	msg := sprintf("알 수 없는 위험 티어입니다: %v", [tier])
}

deny contains msg if {
	input.gates_result != "success"
	msg := sprintf("결정적 게이트가 통과하지 못했습니다 (결과: %v)", [input.gates_result])
}

deny contains msg if {
	count(blocking_findings) > 0
	msg := sprintf("이번 변경으로 발생한 검증된 important 발견 사항이 %d건 있습니다", [count(blocking_findings)])
}

deny contains msg if {
	changed_lines > limits.max_changed_lines
	msg := sprintf(
		"변경 규모가 %v 티어 상한을 넘습니다 (%d줄 > %d줄). 변경을 나누어 주세요",
		[tier, changed_lines, limits.max_changed_lines],
	)
}

deny contains msg if {
	limits.review_agents_required
	input.gates_result == "success"
	not input.review_agents_ran
	msg := "이 티어는 AI 리뷰 에이전트가 필수인데 리뷰 에이전트 결과가 없습니다"
}

deny contains msg if {
	limits.review_agents_required
	count(input.missing_review_agents) > 0
	msg := sprintf("결과를 내지 못한 리뷰 에이전트가 있습니다: %v", [concat(", ", input.missing_review_agents)])
}

# An input that does not say which review agents are missing is not read as a complete review.
deny contains msg if {
	limits.review_agents_required
	input.review_agents_ran
	not is_array(object.get(input, "missing_review_agents", null))
	msg := "정책 입력에 누락된 리뷰 에이전트 목록이 없습니다. 이 버전의 형식이 아닙니다"
}

# Evidence every tier requires: a commit written by an agent says which agent and model wrote
# it and who asked for it.
deny contains msg if {
	input.provenance.agent_authored
	not input.provenance.complete
	msg := sprintf(
		"에이전트가 작성한 커밋 %d개에 provenance 트레일러(Agent, Agent-Model, Requested-By)가 빠져 있습니다",
		[count(input.provenance.incomplete_commits)],
	)
}

# Tests an agent generates against existing code join the regression suite only if they pass
# on every repeated run and measurably improve coverage. Whether the behaviour they assert is
# correct is still a human judgment.
generated_tests if {
	input.test_only
	input.provenance.agent_authored
}

# Only an explicit `admitted: true` counts. A missing artifact reaches the policy as JSON null,
# which is a defined value, so the rules test the positive case and deny everything else.
admission_granted if input.test_admission.admitted == true

admission_reported if is_boolean(input.test_admission.admitted)

deny contains msg if {
	generated_tests
	not admission_reported
	msg := "에이전트가 생성한 테스트 변경인데 테스트 승인 검사(test-admission) 결과가 없습니다"
}

deny contains msg if {
	generated_tests
	admission_reported
	not admission_granted
	msg := sprintf("생성된 테스트가 승인 기준을 통과하지 못했습니다: %v", [admission_reasons])
}

# The denial must not depend on the shape of the reasons the admission job wrote.
default admission_reasons := "사유가 기록되지 않았습니다"

admission_reasons := concat("; ", reasons) if {
	reasons := input.test_admission.reasons
	is_array(reasons)
	count(reasons) > 0
	every reason in reasons { is_string(reason) }
}

# --- warn: shown to the reviewer, never blocks ---------------------------------------------

warn contains msg if {
	pre_existing := [f | some f in verified("important"); f.origin != "introduced"]
	count(pre_existing) > 0
	msg := sprintf("기존 코드의 검증된 important 발견 사항이 %d건 있습니다", [count(pre_existing)])
}

warn contains msg if {
	count(needs_human) > 0
	msg := sprintf("판정 모델이 결론을 내리지 못해 사람의 판단이 필요한 발견 사항이 %d건 있습니다", [count(needs_human)])
}

warn contains msg if {
	count(verified("minor")) > 0
	msg := sprintf("검증된 minor 발견 사항이 %d건 있습니다", [count(verified("minor"))])
}

warn contains msg if {
	generated_tests
	input.test_admission.admitted
	msg := sprintf(
		"생성된 테스트가 커버리지를 개선했습니다 (line %+d, branch %+d). 테스트가 단언하는 동작이 올바른지는 사람이 확인해야 합니다",
		[input.test_admission.delta.line, input.test_admission.delta.branch],
	)
}

# --- decision --------------------------------------------------------------------------------

default allow := false

allow if count(deny) == 0

# A clean low-risk change goes straight to a single approver. Fast-path never applies above T1
# and never lowers the number of human approvals a tier requires.
default fast_path := false

fast_path if {
	allow
	limits.fast_path_allowed
	count(input.findings) == 0
}

decision := {
	"allow": allow,
	"fast_path": fast_path,
	"tier": tier,
	"deny": sort([m | some m in deny]),
	"warn": sort([m | some m in warn]),
	"required_approvals": object.get(limits, "required_approvals", 2),
	"review_depth": object.get(limits, "review_depth", ""),
	"changed_lines": changed_lines,
	"summary": {
		"important": count(verified("important")),
		"minor": count(verified("minor")),
		"needs_human": count(needs_human),
	},
}
