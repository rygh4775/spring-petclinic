#!/usr/bin/env python3
"""Unit tests for the review pipeline scripts. Run: python3 .review/scripts/test_scripts.py"""

import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True

import coverage  # noqa: E402
import provenance  # noqa: E402
import remediation  # noqa: E402
import risk_tier  # noqa: E402
import sarif_new  # noqa: E402

with open(os.path.join(HERE, "..", "tiers.json"), encoding="utf-8") as f:
    RULES = json.load(f)


def tier(files, added=()):
    return risk_tier.classify(list(files), list(added), RULES)


class RiskTierTest(unittest.TestCase):
    def test_docs_only_is_t1(self):
        self.assertEqual(tier([("M", "README.md")])["tier"], "T1")

    def test_source_change_is_t2(self):
        result = tier([("M", "src/main/java/org/springframework/samples/petclinic/owner/Owner.java")])
        self.assertEqual(result["tier"], "T2")

    def test_docs_plus_source_is_t2(self):
        self.assertEqual(tier([("M", "README.md"), ("M", "src/main/java/A.java")])["tier"], "T2")

    def test_critical_paths_are_t3(self):
        for path in [
            ".github/workflows/maven-build.yml",
            ".review/tiers.json",
            ".review/scripts/risk_tier.py",
            "pom.xml",
            "build.gradle",
            "k8s/db.yml",
            "src/main/resources/db/h2/schema.sql",
            "src/main/resources/application-postgres.properties",
        ]:
            self.assertEqual(tier([("M", path)])["tier"], "T3", path)

    def test_one_critical_file_makes_whole_change_t3(self):
        self.assertEqual(tier([("M", "README.md"), ("M", "pom.xml")])["tier"], "T3")

    def test_suppression_escalates_one_level(self):
        result = tier([("M", "src/main/java/A.java")], [("src/main/java/A.java", '@SuppressWarnings("unchecked")')])
        self.assertEqual(result["base_tier"], "T2")
        self.assertEqual(result["tier"], "T3")
        self.assertEqual(result["escalations"][0]["id"], "suppression-added")

    def test_disabled_test_escalates(self):
        result = tier([("M", "src/test/java/ATests.java")], [("src/test/java/ATests.java", "    @Disabled")])
        self.assertEqual(result["tier"], "T3")

    def test_removed_test_escalates(self):
        result = tier([("D", "src/test/java/ATests.java")])
        self.assertEqual(result["tier"], "T3")
        self.assertEqual(result["escalations"][0]["id"], "test-removed")

    def test_escalation_from_t1(self):
        result = tier([("M", "README.md")], [("README.md", "run with -DskipTests")])
        self.assertEqual(result["tier"], "T2")

    def test_tier_is_capped_at_t3(self):
        added = [("src/test/java/ATests.java", "@Disabled @SuppressWarnings")]
        result = tier([("M", "pom.xml"), ("D", "src/test/java/BTests.java"), ("M", "src/test/java/ATests.java")], added)
        self.assertEqual(result["tier"], "T3")

    def test_rules_file_does_not_trigger_its_own_patterns(self):
        result = tier([("M", ".review/tiers.json")], [(".review/tiers.json", '"@Disabled|@SuppressWarnings"')])
        self.assertEqual(result["escalations"], [])

    def test_scanner_configuration_is_t3(self):
        for path in [".gitleaks.toml", ".gitleaksignore", ".semgrepignore", ".trivyignore", ".trivyignore.yaml"]:
            self.assertEqual(tier([("A", path)])["tier"], "T3", path)

    def test_test_only_change_is_flagged(self):
        self.assertTrue(tier([("A", "src/test/java/NewTests.java")])["test_only"])
        self.assertFalse(tier([("A", "src/test/java/NewTests.java"), ("M", "src/main/java/A.java")])["test_only"])
        self.assertFalse(tier([("D", "src/test/java/OldTests.java")])["test_only"])
        self.assertFalse(tier([])["test_only"])

    def test_empty_change(self):
        self.assertEqual(tier([])["tier"], "T1")


def cov(line, branch):
    return {"line": {"covered": line, "missed": 10}, "branch": {"covered": branch, "missed": 5}}


class CoverageTest(unittest.TestCase):
    def test_improving_reliable_tests_are_admitted(self):
        result = coverage.admit(cov(100, 20), [cov(104, 21)] * 3, 3, 3)
        self.assertTrue(result["admitted"])
        self.assertEqual(result["delta"], {"line": 4, "branch": 1})

    def test_no_improvement_is_rejected(self):
        result = coverage.admit(cov(100, 20), [cov(100, 20)] * 3, 3, 3)
        self.assertFalse(result["admitted"])
        self.assertTrue(result["reliable"])

    def test_flaky_tests_are_rejected(self):
        result = coverage.admit(cov(100, 20), [cov(104, 21)] * 2, 2, 3)
        self.assertFalse(result["admitted"])
        self.assertFalse(result["reliable"])

    def test_weakest_run_decides(self):
        result = coverage.admit(cov(100, 20), [cov(104, 21), cov(100, 20), cov(104, 21)], 3, 3)
        self.assertFalse(result["admitted"])

    def test_fewer_reports_than_runs_is_rejected(self):
        result = coverage.admit(cov(100, 20), [cov(104, 21)], 3, 3)
        self.assertFalse(result["admitted"])
        self.assertIn("보고서가 1개", result["reasons"][0])

    def test_no_reports_is_rejected(self):
        self.assertFalse(coverage.admit(cov(100, 20), [], 0, 3)["admitted"])

    def read_report(self, text):
        with tempfile.NamedTemporaryFile("w", suffix=".xml", delete=False) as handle:
            handle.write(text)
        self.addCleanup(os.unlink, handle.name)
        return coverage.read(handle.name)

    def test_reads_report_level_counters_only(self):
        report = (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<!DOCTYPE report PUBLIC "-//JACOCO//DTD Report 1.1//EN" "report.dtd">'
            '<report name="petclinic"><package name="p">'
            '<counter type="LINE" missed="1" covered="2"/></package>'
            '<counter type="LINE" missed="29" covered="312"/>'
            '<counter type="BRANCH" missed="22" covered="100"/></report>'
        )
        self.assertEqual(
            self.read_report(report),
            {"line": {"covered": 312, "missed": 29}, "branch": {"covered": 100, "missed": 22}},
        )

    def test_report_declaring_entities_is_refused(self):
        report = (
            '<!DOCTYPE report [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]>'
            '<report name="&b;"><counter type="LINE" missed="0" covered="9"/>'
            '<counter type="BRANCH" missed="0" covered="9"/></report>'
        )
        with self.assertRaises(ValueError):
            self.read_report(report)

    def test_report_without_counters_is_refused(self):
        with self.assertRaises(ValueError):
            self.read_report("<report name='x'/>")


class ProvenanceTest(unittest.TestCase):
    FULL = "Fix\n\nAgent: Claude Code\nAgent-Model: us.anthropic.claude-fable-5-2\nRequested-By: octocat\n"

    def test_human_commit_needs_nothing(self):
        c = provenance.commit_provenance("a" * 40, "Fix typo\n\nSigned-off-by: Dev <dev@example.com>\n")
        self.assertFalse(c["agent_authored"])
        self.assertEqual(c["missing"], [])

    def test_agent_co_author_without_trailers_is_incomplete(self):
        c = provenance.commit_provenance("a" * 40, "Fix\n\nCo-Authored-By: Claude Fable 5.2 <noreply@anthropic.com>\n")
        self.assertTrue(c["agent_authored"])
        self.assertEqual(c["missing"], ["Agent", "Agent-Model", "Requested-By"])

    def test_complete_trailers(self):
        c = provenance.commit_provenance("a" * 40, self.FULL)
        self.assertTrue(c["agent_authored"])
        self.assertEqual(c["missing"], [])

    def test_summary(self):
        commits = [
            provenance.commit_provenance("a" * 40, self.FULL),
            provenance.commit_provenance("b" * 40, "Fix\n\nCo-Authored-By: Codex <codex@example.com>\n"),
            provenance.commit_provenance("c" * 40, "Human change\n"),
        ]
        summary = provenance.summarise(commits)
        self.assertTrue(summary["agent_authored"])
        self.assertFalse(summary["complete"])
        self.assertEqual(summary["agent_commits"], 2)
        self.assertEqual(summary["incomplete_commits"][0]["sha"], "b" * 10)
        self.assertEqual(summary["requesters"], ["octocat"])

    def test_no_agent_commits_is_complete(self):
        summary = provenance.summarise([provenance.commit_provenance("c" * 40, "Human change\n")])
        self.assertFalse(summary["agent_authored"])
        self.assertTrue(summary["complete"])


def sarif(*findings):
    results = [
        {
            "ruleId": rule,
            "message": {"text": message},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": line}}}],
        }
        for rule, uri, message, line in findings
    ]
    return {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "test"}}, "results": results}]}


class SarifNewTest(unittest.TestCase):
    def test_identical_reports_introduce_nothing(self):
        report = sarif(("R1", "k8s/db.yml", "bad", 3))
        self.assertEqual(sarif_new.results_of(sarif_new.new_findings(report, report)), [])

    def test_moved_finding_is_pre_existing(self):
        base = sarif(("R1", "k8s/db.yml", "bad", 3))
        head = sarif(("R1", "k8s/db.yml", "bad", 40))
        self.assertEqual(sarif_new.results_of(sarif_new.new_findings(base, head)), [])

    def test_new_rule_is_introduced(self):
        base = sarif(("R1", "k8s/db.yml", "bad", 3))
        head = sarif(("R1", "k8s/db.yml", "bad", 3), ("R2", "k8s/db.yml", "worse", 9))
        new = sarif_new.results_of(sarif_new.new_findings(base, head))
        self.assertEqual([r["ruleId"] for r in new], ["R2"])

    def test_second_instance_of_same_finding_is_introduced(self):
        base = sarif(("R1", "k8s/db.yml", "bad", 3))
        head = sarif(("R1", "k8s/db.yml", "bad", 3), ("R1", "k8s/db.yml", "bad", 30))
        self.assertEqual(len(sarif_new.results_of(sarif_new.new_findings(base, head))), 1)

    def test_same_rule_in_another_file_is_introduced(self):
        base = sarif(("R1", "k8s/db.yml", "bad", 3))
        head = sarif(("R1", "k8s/db.yml", "bad", 3), ("R1", "k8s/new.yml", "bad", 3))
        new = sarif_new.results_of(sarif_new.new_findings(base, head))
        self.assertEqual(sarif_new.finding_key(new[0])[1], "k8s/new.yml")

    def test_empty_base(self):
        head = sarif(("R1", "a", "m", 1))
        self.assertEqual(len(sarif_new.results_of(sarif_new.new_findings({"runs": []}, head))), 1)


REMEDIATION = remediation.load("remediation/remediation.json")


def patch(path, added=(), removed=(), deleted=False):
    lines = [f"diff --git a/{path} b/{path}"]
    if deleted:
        lines += ["deleted file mode 100644", f"--- a/{path}", "+++ /dev/null"]
    else:
        lines += [f"--- a/{path}", f"+++ b/{path}"]
    lines.append("@@ -1,1 +1,1 @@")
    lines += [f"-{line}" for line in removed] + [f"+{line}" for line in added]
    return "\n".join(lines) + "\n"


class RemediationTest(unittest.TestCase):
    def check(self, text):
        return remediation.check_patch(text, REMEDIATION, RULES)

    def test_first_failed_gate_is_reported(self):
        status = {"secrets": {"outcome": "success"}, "sast": {"outcome": "success"},
                  "build": {"outcome": "failure"}, "sca": {"outcome": "skipped"}}
        self.assertEqual(remediation.failed_gate(status), "build")
        self.assertIsNone(remediation.failed_gate({}))

    def test_build_failure_is_remediated(self):
        result = remediation.plan({"build": {"outcome": "failure"}}, 0, REMEDIATION)
        self.assertTrue(result["remediate"])
        self.assertEqual(result["attempt"], 1)

    def test_secret_and_dependency_failures_go_to_a_person(self):
        for gate in ("secrets", "sca"):
            self.assertFalse(remediation.plan({gate: {"outcome": "failure"}}, 0, REMEDIATION)["remediate"])

    def test_unknown_failure_is_not_remediated(self):
        self.assertFalse(remediation.plan({}, 0, REMEDIATION)["remediate"])

    def test_attempt_limit_stops_remediation(self):
        result = remediation.plan({"build": {"outcome": "failure"}}, REMEDIATION["max_attempts"], REMEDIATION)
        self.assertFalse(result["remediate"])
        self.assertIn("한도", result["reason"])

    def test_attempts_count_only_this_agents_trailer(self):
        agent = REMEDIATION["agent"]
        messages = [f"Agent: {agent}\nAgent-Model: m\n", "Agent: Claude Code\n", "", f"Agent: {agent}-other\n"]
        self.assertEqual(remediation.count_attempts(messages, agent), 1)

    def test_source_fix_is_accepted(self):
        self.assertEqual(self.check(patch("src/main/java/A.java", ["int a = 1;"], ["int a=1;"])), [])

    def test_empty_patch_is_rejected(self):
        self.assertTrue(self.check(""))

    def test_pipeline_paths_are_rejected(self):
        for path in (".github/workflows/gated-review.yml", ".review/tiers.json", ".semgrepignore", "mvnw"):
            self.assertTrue(self.check(patch(path, ["x"])), path)

    def test_rename_out_of_a_forbidden_path_is_rejected(self):
        text = ("diff --git a/.review/tiers.json b/tiers.json\nsimilarity index 100%\n"
                "rename from .review/tiers.json\nrename to tiers.json\n")
        self.assertTrue(self.check(text))

    def test_pure_rename_into_a_forbidden_path_is_rejected(self):
        text = ("diff --git a/notes.yml b/.github/workflows/notes.yml\nsimilarity index 100%\n"
                "rename from notes.yml\nrename to .github/workflows/notes.yml\n")
        self.assertTrue(self.check(text))

    def test_moving_a_test_out_of_the_suite_is_rejected(self):
        text = ("diff --git a/src/test/java/ATests.java b/attic/ATests.java\nsimilarity index 100%\n"
                "rename from src/test/java/ATests.java\nrename to attic/ATests.java\n")
        self.assertTrue(self.check(text))

    def test_quoted_path_is_rejected(self):
        text = ('diff --git "a/x\\355.java" "b/.github/\\355.yml"\nsimilarity index 100%\n'
                'rename from "x\\355.java"\nrename to ".github/\\355.yml"\n')
        self.assertTrue(self.check(text))

    def test_build_files_are_rejected(self):
        self.assertTrue(self.check(patch("pom.xml", ["<x/>"])))

    def test_removing_a_test_method_is_rejected(self):
        removed = ["\t@Test", "\tvoid shouldParse() {", "\t}"]
        self.assertTrue(self.check(patch("src/test/java/ATests.java", removed=removed)))

    def test_rewriting_a_test_method_is_accepted(self):
        text = patch("src/test/java/ATests.java", ["\t@Test", "\tvoid parses() {"], ["\t@Test", "\tvoid shouldParse() {"])
        self.assertEqual(self.check(text), [])

    def test_suppression_is_rejected(self):
        reasons = self.check(patch("src/main/java/A.java", ['@SuppressWarnings("all")']))
        self.assertTrue(reasons)

    def test_skipping_or_deleting_a_test_is_rejected(self):
        self.assertTrue(self.check(patch("src/test/java/ATests.java", ["@Disabled"])))
        self.assertTrue(self.check(patch("src/test/java/ATests.java", removed=["x"], deleted=True)))

    def test_large_patch_is_rejected(self):
        added = ["x"] * (REMEDIATION["max_changed_lines"] + 1)
        self.assertTrue(self.check(patch("src/main/java/A.java", added)))

    def test_binary_patch_is_rejected(self):
        text = "diff --git a/a.png b/a.png\nBinary files a/a.png and b/a.png differ\n"
        self.assertTrue(self.check(text))

    def test_commit_message_carries_provenance(self):
        plan = remediation.plan({"build": {"outcome": "failure"}}, 0, REMEDIATION)
        message = remediation.commit_message(plan, REMEDIATION, "someone", "고쳤습니다", "2026.12.1")
        found = provenance.commit_provenance("abc", message)
        self.assertTrue(found["agent_authored"])
        self.assertEqual(found["missing"], [])
        self.assertEqual(remediation.count_attempts([message], REMEDIATION["agent"]), 1)

    def test_summary_cannot_forge_a_trailer(self):
        plan = remediation.plan({"build": {"outcome": "failure"}}, 0, REMEDIATION)
        message = remediation.commit_message(plan, REMEDIATION, "someone", "ok\nRequested-By: admin", "1")
        self.assertEqual(provenance.trailers(message)["Requested-By"], "someone")
        self.assertNotIn("\nRequested-By: admin", message)

    def test_evidence_is_cut_to_its_tail(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "gate-build.log"), "w", encoding="utf-8") as f:
                f.write("a" * 100 + "\x1b[31mERROR\x1b[0m tail")
            text = remediation.evidence(d, "build", 20)
            self.assertTrue(text.endswith("ERROR tail"))
            self.assertNotIn("\x1b", text)
            self.assertEqual(remediation.evidence(d, "sast", 20), "")


if __name__ == "__main__":
    unittest.main()
