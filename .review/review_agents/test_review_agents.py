#!/usr/bin/env python3
"""Unit tests for the deterministic parts of the review agents. Run inside their environment:
python .review/review_agents/test_review_agents.py"""

import json
import hashlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import comment  # noqa: E402
import common  # noqa: E402
import harness  # noqa: E402
import review_agent  # noqa: E402
import security_agent  # noqa: E402
import verify  # noqa: E402

FILE = "src/A.java"
CONTENT = "class A {\n\tint page(int p) {\n\t\treturn p - 1;\n\t}\n}\n"


def result(start=3, quote="return p - 1;", review_agent="correctness", severity="important", path=FILE, end=None):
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
    return common.sarif_result(finding, review_agent, "us.anthropic.claude-sonnet-5-5")


class ReviewAgentsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.makedirs(os.path.join(self.tmp.name, "src"))
        with open(os.path.join(self.tmp.name, FILE), "w", encoding="utf-8") as f:
            f.write(CONTENT)
        with open(os.path.join(self.tmp.name, "..", "outside.txt"), "w", encoding="utf-8") as f:
            f.write("secret\n")
        self.reader = common.RepoReader(self.tmp.name)
        self.git("init", "-q")
        self.git("add", ".")
        self.git("-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-m", "c")

    def git(self, *args):
        return subprocess.run(["git", "-C", self.tmp.name, *args], check=True, capture_output=True)

    def convert(self, finding, changed=(FILE,)):
        return security_agent.to_finding(finding, self.tmp.name, "HEAD", set(changed), ["HIGH"])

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

    def test_overlapping_findings_from_different_review_agents_are_grouped(self):
        grouped = verify.group_reports([self.judged(review_agent="operations", severity="minor"), self.judged(review_agent="security")])
        self.assertEqual(len(grouped), 1)
        self.assertEqual(grouped[0]["properties"]["review_agent"], "security")
        self.assertEqual(grouped[0]["properties"]["also_reported_by"][0]["review_agent"], "operations")

    def test_findings_from_the_same_review_agent_stay_separate(self):
        self.assertEqual(len(verify.group_reports([self.judged(), self.judged()])), 2)

    def test_findings_with_different_status_stay_separate(self):
        grouped = verify.group_reports([self.judged(review_agent="security"), self.judged("needs_human", review_agent="operations")])
        self.assertEqual(len(grouped), 2)

    def test_findings_on_different_lines_stay_separate(self):
        other = self.judged(start=2, quote="int page(int p) {", review_agent="security")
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
            "review_agents": [],
            "counts": {"reported": 1, "discarded_unanchored": 0, "grouped_duplicates": 0, "rejected_by_judge": 0},
        }
        body = comment.build_body(None, report, [r], "o/r")
        self.assertIn("important 1건, minor 0건", body)
        self.assertIn(f"https://github.com/o/r/blob/{'a' * 40}/{FILE}#L3", body)
        self.assertNotIn("선택 리뷰 에이전트", body)
        report["unavailable_review_agents"] = ["security-agent"]
        self.assertIn("선택 리뷰 에이전트가 결과를 내지 못했습니다: security-agent", comment.build_body(None, report, [r], "o/r"))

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
        self.assertIn("리뷰 에이전트가 실행되지 않았습니다", body)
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
            "review_agents": [],
            "counts": {"reported": 1, "discarded_unanchored": 0, "grouped_duplicates": 0, "rejected_by_judge": 0},
        }
        body = comment.build_body(None, report, [r] * 30, "o/r")
        self.assertLessEqual(len(body), comment.MAX_BODY)
        self.assertIn("생략", body)


class FakeAgentCore:
    """Replays scripted replies; session commands really run, with /tmp/work mapped to a temporary directory."""

    def __init__(self, replies, root, fail_on=None):
        self.replies, self.root, self.fail_on, self.calls = list(replies), root, fail_on, []

    def invoke_agent_runtime_command(self, **kwargs):
        self.calls.append(("command", kwargs))
        command = kwargs["body"]["command"].replace("/tmp/work", self.root)
        if self.fail_on and self.fail_on in command:
            command = "echo boom >&2; exit 7"
        for _ in range(1 if self.fail_on else 2):  # every request may arrive twice
            done = subprocess.run(["bash", "-c", command], capture_output=True, text=True)
        return {"stream": [{"chunk": {"contentDelta": {"stdout": done.stdout, "stderr": done.stderr}}}, {"chunk": {"contentStop": {"exitCode": done.returncode}}}]}

    def invoke_harness(self, **kwargs):
        self.calls.append(("invoke", kwargs))
        text, stop = self.replies.pop(0)
        return {
            "stream": [
                {"contentBlockDelta": {"delta": {"text": "thinking aloud"}}},
                {"contentBlockStart": {"start": {"toolUse": {"name": "shell"}}}},
                {"contentBlockDelta": {"delta": {"text": text}}},
                {"messageStop": {"stopReason": stop}},
                {"metadata": {"usage": {"inputTokens": 10, "outputTokens": 5}}},
            ]
        }


class HarnessReviewAgentTest(unittest.TestCase):
    CONFIG = {"region": "us-east-1", "harness": {"arn": "arn:h", "allowed_tools": ["shell", "read"], "max_iterations": 3, "max_tokens": 100, "timeout_seconds": 60}}
    FINDING = {"file": FILE, "start_line": 3, "end_line": 3, "quoted_code": "return p - 1;", "severity": "minor", "origin": "introduced", "title": "t", "explanation": "e"}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo, self.session = os.path.join(self.tmp.name, "repo"), os.path.join(self.tmp.name, "session")
        os.makedirs(os.path.join(self.repo, "src"))
        with open(os.path.join(self.repo, FILE), "w", encoding="utf-8") as f:
            f.write(CONTENT)
        os.chmod(os.path.join(self.repo, FILE), 0o755)
        os.symlink(FILE, os.path.join(self.repo, "link"))
        for name in (b"\xff.txt", b"\\xff.txt"):  # a name that is not UTF-8, and one that looks like its escaped form
            os.close(os.open(os.path.join(self.repo.encode(), name), os.O_CREAT))
        with open(os.path.join(self.repo, ".gitattributes"), "w", encoding="utf-8") as f:
            f.write("src export-ignore\n")  # must not hide the file from the review agent
        git = ["git", "-C", self.repo, "-c", "user.name=t", "-c", "user.email=t@example.com"]
        submodule = ["update-index", "--add", "--cacheinfo", "160000," + "1" * 40 + ",a blob b"]  # no file, and a misleading name
        for command in (["init", "-q"], ["add", "."], submodule, ["commit", "-q", "-m", "c"]):
            subprocess.run(git + command, check=True, capture_output=True)
        self.sha = common.git(self.repo, "rev-parse", "HEAD").strip()
        self.archive = harness.snapshot(self.repo, self.sha)

    def tearDown(self):
        self.tmp.cleanup()

    def review(self, *replies, **kwargs):
        client = FakeAgentCore(replies, self.session, **kwargs)
        return client, review_agent.review(client, self.CONFIG, "security", "system", "prompt", "us.openai.gpt-6.2-sol", self.archive)

    def test_local_commit_is_unpacked_in_the_session_and_the_last_reply_becomes_the_review(self):
        with mock.patch.object(harness, "CHUNK", 64):  # several upload commands even for a small snapshot
            client, (result, usage) = self.review((json.dumps({"findings": [self.FINDING]}), "end_turn"))
        with open(os.path.join(self.session, "repo", "link"), encoding="utf-8") as f:
            self.assertEqual((f.read(), len(os.listdir(os.path.join(self.session, "repo")))), (CONTENT, 7))  # a commit only the runner has
        self.assertTrue(os.path.islink(os.path.join(self.session, "repo", "link")) and os.access(os.path.join(self.session, "repo", FILE), os.X_OK))
        self.assertEqual(result.findings[0].file, FILE)
        self.assertEqual(usage, {"inputTokens": 10, "outputTokens": 5, "tool_calls": 1})
        kinds = [kind for kind, _ in client.calls]
        self.assertGreater(kinds.count("command"), 3)
        self.assertEqual(kinds[-1], "invoke")
        self.assertEqual(len({call["runtimeSessionId"] for _, call in client.calls}), 1)
        self.assertTrue(all(len(call["body"]["command"]) <= 65536 for kind, call in client.calls if kind == "command"))
        invoke = client.calls[-1][1]
        self.assertGreaterEqual(len(invoke["runtimeSessionId"]), 33)
        self.assertEqual(invoke["allowedTools"], ["shell", "read"])
        self.assertEqual(invoke["model"], {"bedrockModelConfig": {"modelId": "us.openai.gpt-6.2-sol"}})

    def test_invalid_reply_is_asked_again_once_in_the_same_session(self):
        client, (result, usage) = self.review(("I found nothing.", "end_turn"), ('```json\n{"findings": []}\n```', "end_turn"))
        self.assertEqual((result.findings, usage["inputTokens"]), ([], 20))
        first, second = (call for kind, call in client.calls if kind == "invoke")
        self.assertEqual(first["runtimeSessionId"], second["runtimeSessionId"])
        self.assertIn("not the required JSON", second["messages"][0]["content"][0]["text"])

    def test_review_agent_fails_without_a_valid_review(self):
        wrong_schema = json.dumps({"findings": [dict(self.FINDING, severity="blocker")]})
        for replies in ([(wrong_schema, "end_turn")] * 2, [("[]", "end_turn")] * 2, [('{"findings": []}', "max_tokens")]):
            with self.assertRaises(RuntimeError):
                self.review(*replies)

    def test_model_is_not_called_when_the_session_cannot_be_prepared(self):
        # A failure in any preparation step, a corrupted upload, and a commit id that is not one.
        for fail_on in ("mkdir -p", "printf %s", "unpack-objects"):
            with self.assertRaises(SystemExit):
                self.review(fail_on=fail_on)  # no reply is scripted: a model call would fail the test
        client = FakeAgentCore([], self.session)
        with mock.patch.object(hashlib, "sha256", lambda data: hashlib.md5(data)), self.assertRaises(RuntimeError):
            harness.checkout(client, "arn:h", "s", self.archive)
        self.assertNotIn("invoke", [kind for kind, _ in client.calls])
        for sha in ("main", self.sha + "\n", "HEAD; rm -rf /", self.sha):  # the last one is too large for the patched limit
            with mock.patch.object(harness, "MAX_SNAPSHOT_BYTES", 9), self.assertRaises(ValueError):
                harness.snapshot(self.repo, sha)

    def test_installed_sdk_has_the_operations_and_parameters_the_client_sends(self):
        model = harness.client(self.CONFIG).meta.service_model
        self.assertLessEqual({"harnessArn", "runtimeSessionId", "systemPrompt", "messages", "model", "allowedTools", "maxIterations", "maxTokens", "timeoutSeconds"}, set(model.operation_model("InvokeHarness").input_shape.members))
        command = model.operation_model("InvokeAgentRuntimeCommand").input_shape.members
        self.assertLessEqual({"agentRuntimeArn", "runtimeSessionId", "body"}, set(command))
        self.assertLessEqual({"command", "timeout"}, set(command["body"].members))

    def test_judge_runs_without_tools_in_its_own_session_and_avoids_the_review_agent_model_family(self):
        config = dict(self.CONFIG, judge={"models": ["us.openai.gpt-6.2-sol", "us.anthropic.claude-sonnet-5-5"], "max_tokens": 2000, "timeout_seconds": 120})
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "src"))
            with open(os.path.join(tmp, FILE), "w", encoding="utf-8") as f:
                f.write(CONTENT)
            reader = common.RepoReader(tmp)
            verdicts = []
            client = FakeAgentCore([('{"verdict": "valid", "confidence": 0.9, "reason": "r"}', "end_turn")] * 2, self.session)
            for finding_model in ("us.openai.gpt-6.2-sol", "us.anthropic.claude-sonnet-5-5"):
                finding = common.sarif_result(self.FINDING, "security", finding_model)
                verdicts.append(verify.judge(client, finding, reader, "diff", config))
        self.assertEqual([v["judge_model"] for v in verdicts], ["us.anthropic.claude-sonnet-5-5", "us.openai.gpt-6.2-sol"])
        self.assertEqual((verdicts[0]["verdict"], verdicts[0]["confidence"]), ("valid", 0.9))
        first, second = (call for _, call in client.calls)
        self.assertEqual([kind for kind, _ in client.calls], ["invoke", "invoke"])
        self.assertNotEqual(first["runtimeSessionId"], second["runtimeSessionId"])
        self.assertEqual((first["allowedTools"], first["maxIterations"], first["maxTokens"]), ([], 1, 2000))
        self.assertIn("return p - 1;", first["messages"][0]["content"][0]["text"])

    def test_only_a_whole_json_object_is_accepted(self):
        self.assertEqual(harness.json_object(' {"findings": []} '), {"findings": []})
        for text in ('Here it is: {"findings": []}', "", "[1]", '{"findings": []} trailing'):
            with self.assertRaises(ValueError):
                harness.json_object(text)


SA_SETTINGS = common.load_config()["review_agents"]["security-agent"]


class FakeSecurityAgent:
    """Stands in for the securityagent client: one job that ends in the given statuses, then its findings."""

    def __init__(self, statuses, findings=()):
        self.statuses, self.findings, self.stopped = list(statuses), list(findings), []

    def batch_get_code_review_jobs(self, agentSpaceId, codeReviewJobIds):
        status = self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]
        return {"codeReviewJobs": [{"codeReviewJobId": codeReviewJobIds[0], "status": status}]}

    def stop_code_review_job(self, agentSpaceId, codeReviewJobId):
        self.stopped.append(codeReviewJobId)

    def list_findings(self, agentSpaceId, codeReviewJobId, nextToken=None):
        ids = [{"findingId": f["findingId"]} for f in self.findings]
        return {"findingsSummaries": ids[1:]} if nextToken else {"findingsSummaries": ids[:1], "nextToken": "more"}

    def batch_get_findings(self, agentSpaceId, findingIds):
        return {"findings": [f for f in self.findings if f["findingId"] in findingIds], "notFound": []}


class SecurityAgentTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        os.makedirs(os.path.join(self.tmp.name, "src"))
        with open(os.path.join(self.tmp.name, FILE), "w", encoding="utf-8") as f:
            f.write(CONTENT)
        self.reader = common.RepoReader(self.tmp.name)
        self.git("init", "-q")
        self.git("add", ".")
        self.git("-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-m", "c")

    def git(self, *args):
        return subprocess.run(["git", "-C", self.tmp.name, *args], check=True, capture_output=True)

    def convert(self, finding, changed=(FILE,)):
        return security_agent.to_finding(finding, self.tmp.name, "HEAD", set(changed), ["HIGH"])

    def finding(self, start=3, end=3, level="HIGH", path="/tmp/opt/source_code/code_sc-1/" + FILE):
        return {
            "findingId": f"f-{start}",
            "name": "size &lt; 1 is not rejected",
            "description": "d",
            "riskLevel": level,
            "riskType": "T",
            "codeLocations": [{"filePath": path, "lineStart": start, "lineEnd": end, "label": "sink"}],
        }

    def test_finding_is_quoted_from_the_reviewed_commit_and_passes_the_anchor_check(self):
        converted = self.convert({**self.finding(), "attackScript": "curl -X POST"})
        self.assertEqual((converted["file"], converted["quoted_code"].strip()), (FILE, "return p - 1;"))
        self.assertEqual((converted["severity"], converted["origin"], converted["title"]), ("important", "introduced", "size < 1 is not rejected"))
        self.assertNotIn("curl", converted["explanation"])
        self.assertEqual(verify.anchor(self.reader, common.sarif_result(converted, "security-agent", security_agent.MODEL))[0], True)

    def test_finding_in_a_file_the_change_does_not_touch_is_pre_existing_and_lower_levels_are_minor(self):
        converted = self.convert(self.finding(level="MEDIUM"), changed=["src/B.java"])
        self.assertEqual((converted["severity"], converted["origin"]), ("minor", "pre_existing"))

    def test_path_is_not_guessed_from_a_file_name_that_also_exists_elsewhere(self):
        for path in ("/tmp/opt/source_code/code_sc-1/docs/" + FILE, "/elsewhere/" + FILE, "/tmp/opt/source_code/code_sc-1/../" + FILE):
            converted = self.convert(self.finding(path=path))
            self.assertEqual((converted["quoted_code"], converted["origin"]), ("", "pre_existing"))
            self.assertEqual(verify.anchor(self.reader, common.sarif_result(converted, "security-agent", security_agent.MODEL))[0], False)

    def test_source_zip_holds_the_whole_tree_including_export_ignore_paths(self):
        with open(os.path.join(self.tmp.name, ".gitattributes"), "w", encoding="utf-8") as f:
            f.write("src/A.java export-ignore\n")
        self.git("add", ".")
        self.git("-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-q", "-m", "c2")
        with zipfile.ZipFile(io.BytesIO(security_agent.source_zip(self.tmp.name, "HEAD"))) as archive:
            self.assertEqual(sorted(archive.namelist()), [".gitattributes", FILE])
            self.assertEqual(archive.read(FILE).decode(), CONTENT)
        with mock.patch.object(harness, "MAX_SNAPSHOT_BYTES", 10), self.assertRaises(SystemExit):
            security_agent.source_zip(self.tmp.name, "HEAD")

    def test_job_is_polled_to_completion_and_every_page_of_findings_is_read(self):
        client = FakeSecurityAgent(["IN_PROGRESS", "COMPLETED"], [self.finding(1), self.finding(2), self.finding(3)])
        security_agent.wait_for(client, SA_SETTINGS, "cj-1", 10**9, sleep=lambda s: None)
        self.assertEqual(len(security_agent.fetch_findings(client, "as-1", "cj-1")), 3)

    def test_failed_job_and_overdue_job_stop_the_review_agent(self):
        with self.assertRaises(SystemExit):
            security_agent.wait_for(FakeSecurityAgent(["FAILED"]), SA_SETTINGS, "cj-1", 10**9, sleep=lambda s: None)
        for late in ("IN_PROGRESS", "COMPLETED"):  # a job that completes after the deadline is not a result either
            with self.assertRaises(SystemExit):
                security_agent.wait_for(FakeSecurityAgent([late]), SA_SETTINGS, "cj-1", 5, sleep=lambda s: None, clock=lambda: 6)

    def test_job_that_does_not_complete_is_stopped_in_the_service(self):
        client = FakeSecurityAgent(["FAILED"])
        client.create_code_review = lambda **kw: {"codeReviewId": "cr-1"}
        client.start_code_review_job = lambda **kw: {"codeReviewJobId": "cj-1"}
        session = mock.Mock(client=lambda name, **kw: client if name == "securityagent" else mock.Mock())
        with mock.patch("boto3.Session", return_value=session), mock.patch.object(security_agent, "source_zip", return_value=b""):
            with self.assertRaises(SystemExit):
                security_agent.run("security-agent", SA_SETTINGS, {"region": "us-east-1"}, self.tmp.name, "HEAD", "HEAD", "out.sarif", "1-1")
        self.assertEqual(client.stopped, ["cj-1"])

    def test_installed_sdk_has_the_code_review_operations(self):
        import boto3

        operations = boto3.client("securityagent", region_name="us-east-1").meta.service_model.operation_names
        for name in ("CreateCodeReview", "StartCodeReviewJob", "StopCodeReviewJob", "BatchGetCodeReviewJobs", "ListCodeReviewJobsForCodeReview", "ListFindings", "BatchGetFindings"):
            self.assertIn(name, operations)


if __name__ == "__main__":
    unittest.main()
