#!/usr/bin/env python3
"""Unit tests for the review pipeline scripts. Run: python3 .review/scripts/test_scripts.py"""

import json
import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True

import coverage  # noqa: E402
import metrics  # noqa: E402
import policy_gate  # noqa: E402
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

    def test_gain_in_one_measure_does_not_offset_loss_in_the_other(self):
        result = coverage.admit(cov(100, 20), [cov(101, 5)] * 3, 3, 3)
        self.assertFalse(result["admitted"])
        self.assertIn("줄었습니다", result["reasons"][0])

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


TEST_FILE = "src/test/java/ATests.java"
SOURCE_FILE = "src/main/java/A.java"


class MetricsTest(unittest.TestCase):
    KEY = {"commit_sha": "abc", "run_id": "1-1", "pr": 7, "recorded_at": "2026-12-18 00:00:00"}

    @staticmethod
    def result(review_agent, status, also=()):
        return {
            "message": {"text": "제목\n둘째 줄"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "A.java"}, "region": {"startLine": 3}}}],
            "properties": {"review_agent": review_agent, "severity": "important", "origin": "introduced",
                           "verification": {"status": status, "verdict": "valid", "confidence": 0.8},
                           "also_reported_by": [{"review_agent": other} for other in also]},
        }

    def build(self):
        gate = {"decision": {"allow": False, "tier": "T3", "changed_lines": 40, "deny": ["사유"],
                             "summary": {"important": 1, "minor": 0, "needs_human": 1}},
                "enforce": True, "provenance": {"agent_authored": True, "complete": True, "agents": ["Claude Code"]}}
        gate_input = {"gates_result": "success", "panel_ran": True,
                      "change": {"files": 2, "lines_added": 30, "lines_deleted": 10}}
        report = {"review_agents": [{"review_agent": "correctness", "model": "m", "usage": {"inputTokens": 10, "outputTokens": 2,
                                                                          "cacheReadInputTokens": 5}},
                            {"review_agent": "security", "model": "m", "usage": {}}],
                  "counts": {"reported": 4}, "rejected": [self.result("security", "rejected")]}
        verified = {"runs": [{"results": [self.result("correctness", "verified", ["security"]),
                                          self.result("correctness", "needs_human")]}]}
        return metrics.build(gate, gate_input, report, verified, self.KEY)

    def test_run_record_carries_the_decision_and_the_change_size(self):
        run, _, _ = self.build()
        self.assertEqual((run["commit_sha"], run["tier"], run["allowed"], run["deny"]), ("abc", "T3", False, ["사유"]))
        self.assertEqual((run["files_changed"], run["changed_lines"], run["reported"]), (2, 40, 4))
        self.assertTrue(run["agent_authored"])

    def test_finding_shared_by_review_agents_counts_for_each_of_them(self):
        _, review_agents, findings = self.build()
        self.assertEqual([f["status"] for f in findings], ["verified", "needs_human", "rejected"])
        self.assertNotIn("title", findings[0])  # model text stays in the review artifacts
        by_review_agent = {review_agent["review_agent"]: review_agent for review_agent in review_agents}
        self.assertEqual((by_review_agent["correctness"]["reported"], by_review_agent["correctness"]["accepted"]), (2, 1))
        self.assertEqual([by_review_agent["security"][k] for k in ("reported", "accepted", "rejected")], [2, 1, 1])
        self.assertEqual(by_review_agent["correctness"]["input_tokens"], 15)
        # the existing tables read the old names until they are recreated
        self.assertEqual((findings[0]["seat"], by_review_agent["security"]["seat"]), (findings[0]["review_agent"], "security"))

    def test_report_in_another_format_is_not_read_as_a_complete_review(self):
        with tempfile.TemporaryDirectory() as d:
            for name, content in (("report.json", {"counts": {}}), ("verified.sarif", {"runs": []})):
                with open(os.path.join(d, name), "w", encoding="utf-8") as f:
                    json.dump(content, f)
            with self.assertRaises(SystemExit):
                policy_gate.load_findings(d)

    def test_run_without_panel_or_decision_still_gives_a_run_record(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", buffering=1) as f:
            f.write('{"decision": {"allow"\n')  # a truncated gate.json counts like a missing one
            run, review_agents, findings = metrics.build(metrics.read_json(f.name), None, None, None, self.KEY)
        self.assertEqual((run["tier"], run["deny"], review_agents, findings), (None, [], [], []))

    def test_records_are_written_one_per_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "findings.json")
            metrics.write_lines(path, self.build()[2])
            with open(path, encoding="utf-8") as f:
                lines = f.read().splitlines()
            self.assertEqual(len(lines), 3)
            self.assertEqual(json.loads(lines[0])["file"], "A.java")
            metrics.write_lines(path, [])  # an empty result must not leave an earlier run's records behind
            self.assertFalse(os.path.exists(path))


class PatchRepo:
    """A scratch repository: patches are made with Git and checked against its head commit."""

    def __init__(self, root):
        self.root = root
        self.git("init", "-q")
        self.write(SOURCE_FILE, "class A {\n\tint a=1;\n}\n")
        self.write(TEST_FILE, "class ATests {\n\t@Test\n\tvoid one() {\n\t}\n\n\t@Test\n\tvoid two() {\n\t}\n}\n")
        self.write(".review/tiers.json", "{}\n")
        self.write("notes.yml", "a: 1\n")
        self.git("add", "-A")
        self.git("-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-m", "base")
        self.head = self.git("rev-parse", "HEAD").strip()

    def git(self, *args):
        return subprocess.run(["git", "-C", self.root, *args], check=True, capture_output=True, text=True).stdout

    def write(self, path, text):
        full = os.path.join(self.root, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as f:
            f.write(text)

    def patch(self, change):
        """The diff `change(self)` makes to the working tree, written to a file; the tree is put back."""
        change(self)
        self.git("add", "-A")
        text = self.git("diff", "--cached", "HEAD")
        self.git("reset", "-q", "--hard", "HEAD")
        return self.save(text)

    def save(self, text):
        path = os.path.join(self.root, ".git", "fix.patch")
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
        return path


class RemediationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scratch = tempfile.TemporaryDirectory()
        cls.repo = PatchRepo(cls.scratch.name)

    @classmethod
    def tearDownClass(cls):
        cls.scratch.cleanup()

    def check(self, change):
        reasons, _ = remediation.check_patch(self.repo.root, self.repo.head, self.repo.patch(change), REMEDIATION, RULES)
        return reasons

    def check_text(self, text):
        reasons, _ = remediation.check_patch(self.repo.root, self.repo.head, self.repo.save(text), REMEDIATION, RULES)
        return reasons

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
        self.assertEqual(self.check(lambda r: r.write(SOURCE_FILE, "class A {\n\tint a = 1;\n}\n")), [])

    def test_accepted_patch_reports_the_tree_it_produces(self):
        patch = self.repo.patch(lambda r: r.write(SOURCE_FILE, "class A {\n}\n"))
        reasons, tree = remediation.check_patch(self.repo.root, self.repo.head, patch, REMEDIATION, RULES)
        self.assertEqual(reasons, [])
        self.assertRegex(tree, "^[0-9a-f]{40}$")
        self.assertEqual(self.repo.git("status", "--porcelain"), "")  # the checkout is left alone

    def test_empty_patch_is_rejected(self):
        self.assertTrue(self.check_text(""))

    def test_patch_that_does_not_apply_is_rejected(self):
        text = "diff --git a/missing.txt b/missing.txt\n--- a/missing.txt\n+++ b/missing.txt\n@@ -1 +1 @@\n-a\n+b\n"
        self.assertIn("적용할 수 없습니다", self.check_text(text)[0])

    def test_pipeline_and_build_paths_are_rejected(self):
        for path in (".github/workflows/gated-review.yml", ".review/tiers.json", ".semgrepignore", "mvnw", "pom.xml"):
            self.assertTrue(self.check(lambda r, path=path: r.write(path, "x\n")), path)

    def test_move_into_a_protected_path_is_rejected(self):
        def move(r):
            r.git("mv", "notes.yml", ".github-notes.yml")
            os.makedirs(os.path.join(r.root, ".github", "workflows"))
            r.git("mv", ".github-notes.yml", ".github/workflows/notes.yml")

        self.assertTrue(self.check(move))

    def test_moving_a_test_out_of_the_suite_is_rejected(self):
        def move(r):
            os.makedirs(os.path.join(r.root, "attic"))
            r.git("mv", TEST_FILE, "attic/ATests.java")

        self.assertTrue(self.check(move))

    def test_non_ascii_path_is_checked_as_git_applies_it(self):
        self.assertTrue(self.check(lambda r: r.write(".review/\ud55c\uae00.json", "{}\n")))

    def test_content_that_looks_like_a_diff_header_does_not_hide_the_path(self):
        # An added line "++ b/harmless" reads as "+++ b/harmless" in the patch text.
        self.assertTrue(self.check(lambda r: r.write(".review/new.txt", "++ b/harmless\n-- a/harmless\n")))
        self.assertTrue(self.check(lambda r: r.write(".review/tiers.json", "++ b/harmless\n")))

    def test_header_like_content_is_still_counted_and_scanned(self):
        text = "++ b/x\n" + "@Disabled\n"
        reasons = self.check(lambda r: r.write(TEST_FILE, text))
        self.assertTrue(any("테스트" in reason for reason in reasons))
        added, removed = remediation.parse_hunks("@@ -1,2 +1,2 @@\n--- a/x\n-b\n+++ b/y\n+c\n")
        self.assertEqual((added, removed), (["++ b/y", "c"], ["-- a/x", "b"]))

    def test_file_name_with_glob_characters_is_read_literally(self):
        def change(r):
            r.write("x[1].txt", "one\n")
            r.write("x1.txt", "a\nb\nc\n")

        _, files = remediation.applied_changes(self.repo.root, self.repo.head, self.repo.patch(change))
        self.assertEqual({f["path"]: f["added"] for f in files}, {"x[1].txt": ["one"], "x1.txt": ["a", "b", "c"]})

    def test_suppression_is_rejected(self):
        self.assertTrue(self.check(lambda r: r.write(SOURCE_FILE, 'class A {\n\t@SuppressWarnings("all")\n\tint a=1;\n}\n')))

    def test_skipping_deleting_or_removing_a_test_is_rejected(self):
        self.assertTrue(self.check(lambda r: r.write(TEST_FILE, "class ATests {\n\t@Disabled\n\t@Test\n\tvoid one() {\n\t}\n\n\t@Test\n\tvoid two() {\n\t}\n}\n")))
        self.assertTrue(self.check(lambda r: os.remove(os.path.join(r.root, TEST_FILE))))
        self.assertTrue(self.check(lambda r: r.write(TEST_FILE, "class ATests {\n\t@Test\n\tvoid one() {\n\t}\n}\n")))

    def test_rewriting_a_test_method_is_accepted(self):
        text = "class ATests {\n\t@Test\n\tvoid first() {\n\t}\n\n\t@Test\n\tvoid two() {\n\t}\n}\n"
        self.assertEqual(self.check(lambda r: r.write(TEST_FILE, text)), [])

    def test_large_patch_is_rejected(self):
        body = "class A {\n" + "\tint x;\n" * (REMEDIATION["max_changed_lines"] + 1) + "}\n"
        self.assertTrue(self.check(lambda r: r.write(SOURCE_FILE, body)))

    def test_binary_and_symlink_changes_are_rejected(self):
        def binary(r):
            with open(os.path.join(r.root, "a.bin"), "wb") as f:
                f.write(bytes(range(256)))

        self.assertTrue(self.check(binary))
        self.assertTrue(self.check(lambda r: os.symlink("/etc/passwd", os.path.join(r.root, "link"))))

    def test_scanner_findings_lead_the_evidence(self):
        sarif = {"runs": [{"results": [{"ruleId": "java.sqli", "message": {"text": "tainted  query"},
                 "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/A.java"}, "region": {"startLine": 7}}}]}]}]}
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "semgrep.sarif"), "w", encoding="utf-8") as f:
                json.dump(sarif, f)
            self.assertIn("java.sqli at src/A.java:7: tainted query", remediation.evidence(d, "sast", 1000))
            self.assertEqual(remediation.evidence(d, "build", 1000), "")
            with open(os.path.join(d, "gate-sast.log"), "w", encoding="utf-8") as f:
                f.write("x" * 5000 + "END")
            for limit in (40, 200, 1000):
                text = remediation.evidence(d, "sast", limit)
                self.assertLessEqual(len(text), limit + len("[... 앞부분 생략 ...]\n"))
                self.assertTrue(text.endswith("END"))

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
