#!/usr/bin/env python3
"""Unit tests for the deterministic parts of the review panel. Run inside the panel environment:
python .review/panel/test_panel.py"""

import json
import os
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import comment  # noqa: E402
import common  # noqa: E402
import ops_agent  # noqa: E402
import verify  # noqa: E402

FILE = "src/A.java"
CONTENT = "class A {\n\tint page(int p) {\n\t\treturn p - 1;\n\t}\n}\n"


def result(start=3, quote="return p - 1;", seat="correctness", severity="important", path=FILE, end=None):
    finding = {
        "file": path,
        "start_line": start,
        "end_line": end or start,
        "quoted_code": quote,
        "severity": severity,
        "origin": "introduced",
        "title": "t",
        "explanation": "e",
    }
    return common.sarif_result(finding, seat, "us.anthropic.claude-sonnet-5-5")


class PanelTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.makedirs(os.path.join(self.tmp.name, "src"))
        with open(os.path.join(self.tmp.name, FILE), "w", encoding="utf-8") as f:
            f.write(CONTENT)
        with open(os.path.join(self.tmp.name, "..", "outside.txt"), "w", encoding="utf-8") as f:
            f.write("secret\n")
        self.reader = common.RepoReader(self.tmp.name)

    def tearDown(self):
        os.remove(os.path.join(self.tmp.name, "..", "outside.txt"))
        self.tmp.cleanup()

    # Stage 1: deterministic anchoring
    def test_matching_quote_is_anchored(self):
        self.assertEqual(verify.anchor(self.reader, result()), (True, "anchored"))

    def test_whitespace_differences_are_ignored(self):
        self.assertTrue(verify.anchor(self.reader, result(quote="  return   p - 1;  "))[0])

    def test_nearby_quote_is_re_anchored(self):
        r = result(start=5, end=900)
        self.assertTrue(verify.anchor(self.reader, r)[0])
        region = r["locations"][0]["physicalLocation"]["region"]
        self.assertEqual((region["startLine"], region["endLine"]), (3, 3))

    def test_quote_spanning_a_blank_line_is_anchored(self):
        with open(os.path.join(self.tmp.name, "src", "B.java"), "w", encoding="utf-8") as f:
            f.write("int a;\n\nint b;\nint c;\n")
        r = result(path="src/B.java", start=1, quote="int a;\n\nint b;")
        self.assertTrue(verify.anchor(self.reader, r)[0])
        region = r["locations"][0]["physicalLocation"]["region"]
        self.assertEqual((region["startLine"], region["endLine"]), (1, 3))

    def test_made_up_quote_is_discarded(self):
        self.assertFalse(verify.anchor(self.reader, result(quote="int madeUp = 42;"))[0])

    def test_missing_file_is_discarded(self):
        self.assertFalse(verify.anchor(self.reader, result(path="src/Missing.java"))[0])

    def test_line_outside_file_is_discarded(self):
        self.assertFalse(verify.anchor(self.reader, result(start=400))[0])

    def test_empty_quote_is_discarded(self):
        self.assertFalse(verify.anchor(self.reader, result(quote="  \n"))[0])

    def test_path_outside_repository_is_discarded(self):
        self.assertFalse(verify.anchor(self.reader, result(path="../outside.txt", start=1, quote="secret"))[0])

    # Repository tools stay inside the checkout
    def test_reader_refuses_paths_outside_the_repository(self):
        self.assertTrue(self.reader.read_file("../outside.txt").startswith("error:"))
        self.assertTrue(self.reader.list_dir("..").startswith("error:"))
        self.assertTrue(self.reader.read_file(".git/config").startswith("error:"))

    def test_reader_reads_and_searches(self):
        self.assertIn("return p - 1;", self.reader.read_file(FILE))
        self.assertIn(f"{FILE}:3:", self.reader.search(r"p - 1"))

    # Duplicates and routing
    def judged(self, status="verified", **kwargs):
        r = result(**kwargs)
        r["properties"]["verification"] = {"status": status}
        return r

    def test_overlapping_findings_from_different_seats_are_grouped(self):
        grouped = verify.group_reports([self.judged(seat="operations", severity="minor"), self.judged(seat="security")])
        self.assertEqual(len(grouped), 1)
        self.assertEqual(grouped[0]["properties"]["seat"], "security")
        self.assertEqual(grouped[0]["properties"]["also_reported_by"][0]["seat"], "operations")

    def test_findings_from_the_same_seat_stay_separate(self):
        self.assertEqual(len(verify.group_reports([self.judged(), self.judged()])), 2)

    def test_findings_with_different_status_stay_separate(self):
        grouped = verify.group_reports([self.judged(seat="security"), self.judged("needs_human", seat="operations")])
        self.assertEqual(len(grouped), 2)

    def test_findings_on_different_lines_stay_separate(self):
        other = self.judged(start=2, quote="int page(int p) {", seat="security")
        self.assertEqual(len(verify.group_reports([other, self.judged()])), 2)

    def test_routing_thresholds(self):
        t = {"valid_threshold": 0.7, "invalid_threshold": 0.7}
        self.assertEqual(verify.route({"verdict": "valid", "confidence": 0.9}, t), "verified")
        self.assertEqual(verify.route({"verdict": "valid", "confidence": 0.5}, t), "needs_human")
        self.assertEqual(verify.route({"verdict": "invalid", "confidence": 0.9}, t), "rejected")
        self.assertEqual(verify.route({"verdict": "invalid", "confidence": 0.5}, t), "needs_human")
        self.assertEqual(verify.route({"verdict": "escalate", "confidence": 0.99}, t), "needs_human")

    # Model choice
    def test_model_from_another_family_is_preferred(self):
        models = ["us.anthropic.claude-sonnet-5-5", "us.openai.gpt-6.2-sol"]
        self.assertEqual(common.candidate_models(models, "anthropic")[0], "us.openai.gpt-6.2-sol")
        self.assertEqual(common.candidate_models(models, "openai")[0], "us.anthropic.claude-sonnet-5-5")
        self.assertEqual(common.candidate_models(models, None), models)

    def test_fallback_moves_to_the_next_model(self):
        def call(model_id):
            if "openai" in model_id:
                raise RuntimeError("throttled")
            return "ok"

        models = ["us.anthropic.claude-sonnet-5-5", "us.openai.gpt-6.2-sol"]
        self.assertEqual(common.run_with_fallback(models, "anthropic", call), ("us.anthropic.claude-sonnet-5-5", "ok"))

    # Comment rendering
    def test_comment_neutralises_mentions_and_markup(self):
        self.assertNotIn("@octocat", comment.clean("ping @octocat <img>"))
        self.assertNotIn("<img>", comment.clean("ping @octocat <img>"))
        cleaned = comment.clean("see [here](https://evil.example/x) or www.evil.example")
        self.assertNotIn("[here](", cleaned)
        self.assertNotIn("https://", cleaned)
        self.assertNotIn("www.evil", cleaned)

    def test_comment_summary_counts(self):
        r = result()
        r["properties"]["verification"] = {"status": "verified", "verdict": "valid", "confidence": 0.9, "reason": "r"}
        report = {
            "head": "a" * 40,
            "tier": "T2",
            "change_size": "1 file changed",
            "seats": [],
            "counts": {"reported": 1, "discarded_unanchored": 0, "grouped_duplicates": 0, "rejected_by_judge": 0},
        }
        body = comment.build_body(None, report, [r], "o/r")
        self.assertIn("important 1건, minor 0건", body)
        self.assertIn(f"https://github.com/o/r/blob/{'a' * 40}/{FILE}#L3", body)

    def gate(self, allow, enforce=True):
        decision = {
            "allow": allow,
            "fast_path": False,
            "tier": "T2",
            "deny": [] if allow else ["차단 사유 @someone"],
            "warn": [],
            "required_approvals": 1,
            "review_depth": "전체 리뷰",
            "changed_lines": 10,
            "summary": {"important": 0 if allow else 1, "minor": 0, "needs_human": 0},
        }
        return {"decision": decision, "head": "b" * 40, "enforce": enforce, "policy_version": "1"}

    def test_comment_leads_with_the_gate_decision(self):
        body = comment.build_body(self.gate(False))
        self.assertTrue(body.startswith(comment.MARKER))
        self.assertIn("## 정책 게이트: 차단", body)
        self.assertNotIn("@someone", body)
        self.assertIn("패널이 실행되지 않았습니다", body)
        self.assertIn("## 정책 게이트: 통과", comment.build_body(self.gate(True)))

    def test_advisory_gate_says_it_does_not_block(self):
        self.assertIn("머지를 막지 않음", comment.build_body(self.gate(False, enforce=False)))

    def test_failed_evaluation_replaces_any_earlier_decision(self):
        body = comment.build_body(self.gate(True), failed_commit="c" * 40)
        self.assertIn("평가 실패", body)
        self.assertNotIn("통과", body)

    def test_oversized_comment_is_truncated(self):
        r = result()
        r["properties"]["verification"] = {"status": "verified", "verdict": "valid", "confidence": 0.9, "reason": "r"}
        r["properties"]["explanation"] = "x" * 5000
        report = {
            "head": "a" * 40,
            "seats": [],
            "counts": {"reported": 1, "discarded_unanchored": 0, "grouped_duplicates": 0, "rejected_by_judge": 0},
        }
        body = comment.build_body(None, report, [r] * 30, "o/r")
        self.assertLessEqual(len(body), comment.MAX_BODY)
        self.assertIn("생략", body)


class OpsAgentTest(unittest.TestCase):
    LINES = {FILE: CONTENT.splitlines()}

    def risk(self, **overrides):
        return {"title": "t", "description": "d", "severity": "critical", "filePath": FILE, "startLine": 3, "endLine": 3, **overrides}

    def convert(self, *risks, limit=12):
        return ops_agent.to_findings({"risks": list(risks)}, self.LINES.get, limit)

    def test_risk_becomes_a_finding_that_anchors(self):
        findings, skipped = self.convert(self.risk(suggestedFix="fix"))
        self.assertEqual(skipped, [])
        self.assertEqual(findings[0]["quoted_code"], "\t\treturn p - 1;")
        self.assertEqual((findings[0]["severity"], findings[0]["suggestion"]), ("important", "fix"))
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "src"))
            with open(os.path.join(tmp, FILE), "w", encoding="utf-8") as f:
                f.write(CONTENT)
            sarif = common.sarif_result(findings[0], "operations", ops_agent.MODEL)
            self.assertEqual(verify.anchor(common.RepoReader(tmp), sarif), (True, "anchored"))
        self.assertEqual(common.model_family(ops_agent.MODEL), ops_agent.MODEL)

    def test_severity_mapping_and_order(self):
        findings, _ = self.convert(self.risk(severity="low"), self.risk(severity="HIGH", startLine=2), self.risk(severity=None))
        self.assertEqual([f["severity"] for f in findings], ["important", "minor", "minor"])
        self.assertEqual(len(self.convert(self.risk(), self.risk(), limit=1)[0]), 1)

    def test_risks_without_a_usable_location_are_skipped(self):
        blank = dict(self.LINES, **{"b.txt": ["", "x"]})
        self.assertEqual(ops_agent.to_findings({"risks": [self.risk(filePath="b.txt", startLine=1)]}, blank.get, 12), ([], ["important"]))
        bad = [self.risk(filePath=None), self.risk(filePath="missing.java"), self.risk(startLine=99), self.risk(startLine=None)]
        findings, skipped = self.convert(*bad, self.risk(startLine=None, severity="low"))
        self.assertEqual((findings, skipped), ([], ["important"] * 4 + ["minor"]))

    def test_quote_is_capped_and_stays_inside_the_file(self):
        findings, _ = self.convert(self.risk(startLine=1, endLine=400), self.risk(startLine=5, endLine=2))
        self.assertEqual((findings[0]["end_line"], findings[1]["end_line"]), (5, 5))

    def test_final_report_is_preferred_and_commit_is_read(self):
        def record(kind, action):
            link = "[9966371](https://github.com/o/r/commit/996637175ed6e6a1adf29fb63e018cd4bfd260b6)"
            report = {"recommendedAction": action, "revisions": {"toRevision": {"revision": link}}}
            return {"recordType": kind, "content": json.dumps({"type": kind, "report": report})}

        records = [record("evidence_based_risk_analysis_report", "BLOCK"), {"recordType": "agent_message", "content": "{}"}]
        self.assertEqual(ops_agent.final_report(records)["recommendedAction"], "BLOCK")
        report = ops_agent.final_report(records + [record("release_analysis_report", "Standard Deployment")])
        self.assertEqual(report["recommendedAction"], "Standard Deployment")
        sha = "996637175ed6e6a1adf29fb63e018cd4bfd260b6"
        self.assertEqual(ops_agent.reviewed_commits(report), {sha})
        branch_only = {"revisions": {"toRevision": {"revision": "[feature](https://github.com/o/r/tree/feature)"}}}
        self.assertEqual(ops_agent.reviewed_commits(branch_only), set())
        located = dict(branch_only, risks=[{"codeLocation": f"[A.java:L3](https://github.com/o/r/blob/{sha}/src/A.java#L3)"}])
        self.assertEqual(ops_agent.reviewed_commits(located), {sha})
        self.assertIsNone(ops_agent.final_report([]))
        self.assertNotIn("Request Permissions", ops_agent.REVIEWED)
        self.assertNotIn("Insufficient Data", ops_agent.REVIEWED)

    def test_task_asks_for_a_static_review_of_the_commit_range(self):
        description = json.loads(ops_agent.task_description("o/r", "b" * 40, "a" * 40))["agentInput"]
        self.assertEqual(description["content"]["githubPrContent"], [{"repository": "o/r", "headBranch": "a" * 40, "base": "b" * 40}])
        self.assertEqual(description["metadata"]["reviewDepth"], "static-analysis")

    def test_review_is_abandoned_at_the_deadline(self):
        class Client:
            def create_backlog_task(self, **kwargs):
                return {"task": {"taskId": "t", "status": "IN_PROGRESS"}}

        with self.assertRaises(TimeoutError):
            ops_agent.run_review(Client(), "space", "{}", "title", deadline=0)


if __name__ == "__main__":
    unittest.main()
