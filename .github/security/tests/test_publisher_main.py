#!/usr/bin/env python3
"""Route tests for the real main() entrypoints of the three trusted publishers."""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlparse

SECURITY_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = SECURITY_DIR.parents[1]
sys.path.insert(0, str(SECURITY_DIR))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import common  # noqa: E402
import publish_critical_issues  # noqa: E402
import publish_medium_issues  # noqa: E402
import publish_policy  # noqa: E402
from publisher_main_support import (  # noqa: E402
    REPO,
    FakeGitHubAPI,
    install_queued_to_in_progress_omission,
)

HEAD = "a" * 40
OLD_HEAD = "f" * 40
MEDIUM_FINDING = {
    "id": "zap:10038:GET:/api/v1/drivers/1",
    "rule": "10038:Medium finding",
    "path": "GET /api/v1/drivers/1",
    "message": "medium finding",
}
HIGH_FINDING = {
    "id": "zap:40018:GET:/api/v1/vehicles",
    "rule": "40018:High finding",
    "path": "GET /api/v1/vehicles",
    "message": "high finding",
}


class PublisherMainCase(unittest.TestCase):
    def setUp(self):
        self.policy = common.load_policy(SECURITY_DIR)
        self.api = FakeGitHubAPI(self.policy)
        self.tmp = tempfile.TemporaryDirectory()
        self.event_path = Path(self.tmp.name) / "event.json"
        self.result_path = Path(self.tmp.name) / "policy-result.json"

    def tearDown(self):
        self.tmp.cleanup()

    def add_pr_and_run(self, run_id=1000, sha=HEAD, **run_kwargs):
        self.api.add_pr(17, sha, head_branch=run_kwargs.get("head_branch", "feature/publisher-tests"))
        return self.api.register_scan_run(run_id, sha, **run_kwargs)

    def add_valid_break_glass(self, pr_number=17, sha=HEAD, run_id=1000, issue_number=500):
        self.api.add_pr(pr_number, sha)
        self.api.register_scan_run(run_id, sha, event="pull_request", high_findings=[HIGH_FINDING])
        now = common.utcnow().replace(microsecond=0)

        def iso(value):
            return value.isoformat().replace("+00:00", "Z")

        created_at = iso(now - timedelta(minutes=5))
        expires_at = iso(now + timedelta(hours=4))
        exception = {
            "schema": "fleetsec.break-glass.v1",
            "pull_request": pr_number,
            "created_at": created_at,
            "expires_at": expires_at,
            "critical_issue": issue_number,
            "authorized_findings": [HIGH_FINDING["id"]],
            "reason": "Emergency hotfix window",
            "risk_acceptance": "Compensating control approved",
        }
        self.api.files[(".security/break-glass.json", sha)] = json.dumps(exception, sort_keys=True).encode("utf-8")
        body = (
            f"<!-- fleetsec-security:critical:pr-{pr_number} -->\n"
            f"<!-- fleetsec-security:findings:{json.dumps([HIGH_FINDING['id']])} -->\n"
            "Critical issue linked to break-glass\n"
        )
        self.api.add_issue(issue_number, "Critical break-glass finding", body, ["security/critical"])
        submitted_at = iso(now - timedelta(minutes=1))
        for index, approver in enumerate(self.policy["break_glass"]["approvers"]):
            self.api.pr_reviews[pr_number].append(
                {
                    "id": 9000 + index,
                    "state": "APPROVED",
                    "commit_id": sha,
                    "submitted_at": submitted_at,
                    "user": {"login": approver["login"], "id": approver["id"]},
                }
            )
        return exception

    def call_main(self, module, event_name: str, event: dict, extra_args: list[str] | None = None):
        self.event_path.write_text(json.dumps(event), encoding="utf-8")
        argv = ["--security-dir", str(SECURITY_DIR)]
        if module is publish_policy:
            argv += ["--output-path", str(self.result_path)]
        if extra_args:
            argv += extra_args
        env = {
            "GITHUB_EVENT_PATH": str(self.event_path),
            "EVENT_NAME": event_name,
            "GITHUB_REPOSITORY": REPO,
            "GITHUB_TOKEN": "dummy-token-not-used",
        }
        stdout = io.StringIO()
        stderr = io.StringIO()
        with mock.patch.dict(os.environ, env, clear=False):
            with mock.patch("urllib.request.urlopen", side_effect=AssertionError("real network call attempted")):
                with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                    if module is publish_policy:
                        rc = module.main(argv, client=self.api, sleep_fn=lambda _seconds: None)
                    else:
                        rc = module.main(argv, client=self.api)
        result = None
        if module is publish_policy and self.result_path.is_file():
            result = json.loads(self.result_path.read_text(encoding="utf-8"))
        return rc, stdout.getvalue(), stderr.getvalue(), result

    def seed_omitted_old_active_watcher(self):
        self.api = FakeGitHubAPI(self.policy)
        exception = self.add_valid_break_glass()
        key = publish_policy.break_glass_watchdog_key(
            17, HEAD, exception["expires_at"], exception
        )
        now = common.utcnow().replace(microsecond=0)
        old_created = (now - timedelta(days=4)).isoformat().replace("+00:00", "Z")
        old_run = self.api.add_watchdog_run(
            17,
            HEAD,
            key,
            1,
            status="waiting",
            conclusion=None,
            run_id=8000,
            created_at=old_created,
        )
        api = self.api

        def transition_before_waiting_query(context):
            if (
                context["filters"].get("status") == "waiting"
                and old_run.get("status") == "waiting"
            ):
                old_run["status"] = "completed"
                old_run["conclusion"] = "failure"

        api.watchdog_before_runs_page = transition_before_waiting_query
        descriptor = {
            "pr_number": 17,
            "head_sha": HEAD,
            "expires_at": exception["expires_at"],
            "watchdog_key": key,
            "chunk": 1,
        }
        return api, old_run, descriptor

    def seed_queued_in_progress_omitted_old_watcher(self, *, dispatch_creates_run=None):
        self.api = FakeGitHubAPI(self.policy)
        exception = self.add_valid_break_glass()
        key = publish_policy.break_glass_watchdog_key(
            17, HEAD, exception["expires_at"], exception
        )
        now = common.utcnow().replace(microsecond=0)
        old_created = (now - timedelta(days=4)).isoformat().replace("+00:00", "Z")
        old_run = self.api.add_watchdog_run(
            17,
            HEAD,
            key,
            1,
            status="queued",
            conclusion=None,
            run_id=8000,
            created_at=old_created,
        )
        transition = install_queued_to_in_progress_omission(self.api, old_run)
        if dispatch_creates_run is not None:
            self.api.dispatch_creates_run = dispatch_creates_run
        descriptor = {
            "pr_number": 17,
            "head_sha": HEAD,
            "expires_at": exception["expires_at"],
            "watchdog_key": key,
            "chunk": 1,
        }
        return self.api, old_run, descriptor, transition

    def assert_queued_transition_sequence(self, api, transition, old_id, *, expected_cycles=None):
        status_queries = [
            call["filters"]["status"]
            for call in api.watchdog_query_calls
            if "status" in call["filters"]
        ]
        expected_order = ["in_progress", "pending", "queued", "requested", "waiting"]
        self.assertTrue(status_queries)
        self.assertEqual(len(status_queries) % len(expected_order), 0)
        cycles = len(status_queries) // len(expected_order)
        if expected_cycles is not None:
            self.assertEqual(cycles, expected_cycles)
        for index in range(0, len(status_queries), len(expected_order)):
            self.assertEqual(
                status_queries[index : index + len(expected_order)], expected_order
            )
        self.assertEqual(len(transition["in_progress_observed_status"]), cycles)
        self.assertEqual(len(transition["queued_observed_status"]), cycles)
        self.assertEqual(set(transition["in_progress_observed_status"]), {"queued"})
        self.assertEqual(set(transition["queued_observed_status"]), {"in_progress"})
        in_progress_calls = [
            call
            for call in api.watchdog_query_calls
            if call["filters"].get("status") == "in_progress"
        ]
        queued_calls = [
            call
            for call in api.watchdog_query_calls
            if call["filters"].get("status") == "queued"
        ]
        self.assertEqual(len(in_progress_calls), cycles)
        self.assertEqual(len(queued_calls), cycles)
        for call in in_progress_calls + queued_calls:
            self.assertNotIn(old_id, call.get("returned_ids", []))
        self.assertFalse(
            any(
                old_id in call.get("returned_ids", [])
                for call in api.watchdog_query_calls
            )
        )


class PublishPolicyMainTests(PublisherMainCase):
    def test_workflow_run_pr_publishes_success_status(self):
        self.add_pr_and_run(1000, HEAD, event="pull_request")
        rc, out, err, result = self.call_main(publish_policy, "workflow_run", {"workflow_run": {"id": 1000}})
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["results"][0]["publish"], "published")
        self.assertEqual(result["results"][0]["state"], "success")
        self.assertEqual(len(self.api.statuses), 1)
        status = self.api.statuses[0]
        self.assertEqual(status["context"], "security-policy")
        self.assertEqual(status["state"], "success")
        self.assertIn("security gate passed", status["description"])

    def test_workflow_run_push_publishes_status(self):
        self.api.register_scan_run(1001, HEAD, event="push", head_branch="main")
        rc, out, err, result = self.call_main(publish_policy, "workflow_run", {"workflow_run": {"id": 1001}})
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(result["results"][0]["publish"], "published")
        self.assertEqual(self.api.statuses[0]["state"], "success")

    def test_workflow_run_stale_run_skips_without_publishing(self):
        self.api.add_pr(17, OLD_HEAD, head_branch="feature/publisher-tests")
        self.api.register_scan_run(1000, HEAD, event="pull_request")
        rc, out, err, result = self.call_main(publish_policy, "workflow_run", {"workflow_run": {"id": 1000}})
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(result["results"][0]["publish"], "stale_run_skipped")
        self.assertEqual(self.api.statuses, [])

    def test_workflow_run_stale_pr_before_publish_skips(self):
        self.add_pr_and_run(1000, HEAD, event="pull_request")
        self.api.pr_get_head_override[17] = [OLD_HEAD]
        rc, out, err, result = self.call_main(publish_policy, "workflow_run", {"workflow_run": {"id": 1000}})
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(result["results"][0]["publish"], "stale_head_skipped")
        self.assertEqual(self.api.statuses, [])

    def test_workflow_run_api_failure_visible_via_error_handler(self):
        self.add_pr_and_run(1000, HEAD, event="pull_request")
        self.api.fail("POST", "/statuses/")
        rc, out, err, result = self.call_main(publish_policy, "workflow_run", {"workflow_run": {"id": 1000}})
        self.assertEqual(rc, 1)
        self.assertTrue(result["errors"])
        self.assertIn("workflow_run handler failed: PipelineError", result["errors"][0])
        self.assertEqual(self.api.statuses, [])

    def test_workflow_run_missing_report_and_blocking_finding_publish_failure(self):
        self.add_pr_and_run(1002, HEAD, event="pull_request", include_artifacts=False)
        rc, out, err, result = self.call_main(publish_policy, "workflow_run", {"workflow_run": {"id": 1002}})
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(result["results"][0]["state"], "failure")
        self.assertTrue(self.api.statuses[-1]["description"].startswith("blocked:"))
        api2 = FakeGitHubAPI(self.policy)
        self.api = api2
        self.add_pr_and_run(1003, HEAD, event="pull_request", high_findings=[HIGH_FINDING])
        rc, out, err, result = self.call_main(publish_policy, "workflow_run", {"workflow_run": {"id": 1003}})
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(result["results"][0]["state"], "failure")
        self.assertIn("require break-glass", self.api.statuses[-1]["description"])

    def test_workflow_run_manual_security_scan_dispatch_is_untrusted_and_not_published(self):
        self.api.register_scan_run(1008, HEAD, event="workflow_dispatch", head_branch="main")
        rc, out, err, result = self.call_main(publish_policy, "workflow_run", {"workflow_run": {"id": 1008}})
        self.assertEqual(rc, 1)
        self.assertIn("untrusted workflow event", result["errors"][0])
        self.assertEqual(self.api.statuses, [])
        permissive = json.loads(json.dumps(self.policy))
        permissive["trusted_workflow"]["allowed_events"].append("workflow_dispatch")
        plan = publish_policy.build_plan(
            self.api,
            permissive,
            "workflow_run",
            {"workflow_run": {"id": 1008}},
            common.iso_now(),
            security_dir=SECURITY_DIR,
        )
        self.assertTrue(any("unsupported workflow_run event" in item for item in plan["errors"]))
        rc, out, err, result = self.call_main(publish_policy, "push", {})
        self.assertEqual(rc, 1)
        self.assertIn("unsupported event: push", result["errors"][0])

    def test_pull_request_review_publishes_and_missing_run_fails(self):
        self.add_pr_and_run(1000, HEAD, event="pull_request")
        rc, out, err, result = self.call_main(
            publish_policy, "pull_request_review", {"pull_request": {"number": 17}}
        )
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(result["results"][0]["publish"], "published")
        self.assertEqual(self.api.statuses[-1]["state"], "success")
        api2 = FakeGitHubAPI(self.policy)
        api2.add_pr(18, HEAD, head_branch="other-branch")
        self.api = api2
        rc, out, err, result = self.call_main(
            publish_policy, "pull_request_review", {"pull_request": {"number": 18}}
        )
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(self.api.statuses[-1]["state"], "failure")
        self.assertIn("missing Security Scan run for head", self.api.statuses[-1]["description"])

    def test_pull_request_review_closed_pr_skipped(self):
        self.api.add_pr(17, HEAD, state="closed")
        rc, out, err, result = self.call_main(
            publish_policy, "pull_request_review", {"pull_request": {"number": 17}}
        )
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(result["results"][0]["publish"], "closed_pr_skipped")
        self.assertEqual(self.api.statuses, [])

    def test_schedule_reevaluates_open_prs_current_head_idempotently(self):
        self.add_pr_and_run(1000, HEAD, event="pull_request")
        self.api.register_scan_run(999, OLD_HEAD, event="pull_request")
        rc, out, err, result = self.call_main(publish_policy, "schedule", {})
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(result["results"][0]["publish"], "published")
        self.assertEqual(len(self.api.statuses), 1)
        rc, out, err, result = self.call_main(publish_policy, "schedule", {})
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(result["results"][0]["publish"], "unchanged_skipped")
        self.assertEqual(len(self.api.statuses), 1)

    def test_workflow_dispatch_with_and_without_pr_number(self):
        self.add_pr_and_run(1000, HEAD, event="pull_request")
        rc, out, err, result = self.call_main(
            publish_policy, "workflow_dispatch", {"inputs": {"pr_number": "17"}}
        )
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(result["results"][0]["publish"], "published")
        self.assertEqual(self.api.statuses[-1]["state"], "success")
        self.assertEqual(result["watchdog_dispatches"], [])
        rc, out, err, result = self.call_main(publish_policy, "workflow_dispatch", {"inputs": {}})
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(result["results"][0]["publish"], "no_pr_number_provided")
        self.assertEqual(result["watchdog_dispatches"], [])

    def test_pull_request_review_valid_break_glass_dispatches_watchdog_idempotently(self):
        exception = self.add_valid_break_glass()
        github_output = Path(self.tmp.name) / "github-output.txt"
        rc, out, err, result = self.call_main(
            publish_policy,
            "pull_request_review",
            {"pull_request": {"number": 17}},
            extra_args=["--github-output", str(github_output)],
        )
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["results"][0]["publish"], "published")
        self.assertEqual(result["results"][0]["state"], "success")
        self.assertIn("break-glass until", self.api.statuses[-1]["description"])
        self.assertEqual(result["results"][0]["watchdog"], "dispatch_required")
        dispatches = result["watchdog_dispatches"]
        self.assertEqual(len(dispatches), 1)
        descriptor = dispatches[0]
        expected_key = publish_policy.break_glass_watchdog_key(17, HEAD, exception["expires_at"], exception)
        self.assertEqual(descriptor["pr_number"], 17)
        self.assertEqual(descriptor["head_sha"], HEAD)
        self.assertEqual(descriptor["expires_at"], exception["expires_at"])
        self.assertEqual(descriptor["watchdog_key"], expected_key)
        self.assertEqual(descriptor["chunk"], 1)
        output_text = github_output.read_text(encoding="utf-8")
        self.assertIn("watchdog_dispatches=", output_text)
        line = [item for item in output_text.splitlines() if item.startswith("watchdog_dispatches=")][0]
        self.assertEqual(json.loads(line.split("=", 1)[1]), dispatches)
        self.assertEqual(len(self.api.workflow_dispatches), 1)
        self.assertEqual(len(self.api.watchdog_runs), 1)
        self.assertEqual(self.api.watchdog_runs[0]["status"], "queued")
        calls = list(self.api.calls)
        dispatch_idx = next(i for i, (m, p) in enumerate(calls) if m == "POST" and p.endswith("/dispatches"))
        confirm_idx = next(
            i
            for i, (m, p) in enumerate(calls)
            if i > dispatch_idx and m == "GET" and "/actions/workflows/" in p and ("/runs" in p)
        )
        status_idx = next(i for i, (m, p) in enumerate(calls) if m == "POST" and "/statuses/" in p)
        self.assertLess(dispatch_idx, confirm_idx)
        self.assertLess(confirm_idx, status_idx)

        rc, out, err, result = self.call_main(
            publish_policy,
            "pull_request_review",
            {"pull_request": {"number": 17}},
        )
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(result["results"][0]["state"], "success")
        self.assertEqual(result["results"][0]["watchdog"], "already_active")
        self.assertEqual(len(result["watchdog_dispatches"]), 1)
        self.assertEqual(len(self.api.workflow_dispatches), 1)
        self.assertEqual(self.api.statuses[-1]["state"], "success")

    def test_break_glass_green_requires_confirmed_watchdog_run(self):
        self.add_valid_break_glass()
        self.api.dispatch_creates_run = False
        rc, out, err, result = self.call_main(
            publish_policy, "pull_request_review", {"pull_request": {"number": 17}}
        )
        self.assertEqual(rc, 1, out + err)
        self.assertEqual(result["results"][0]["state"], "failure")
        self.assertEqual(result["results"][0]["watchdog"], "not_confirmed")
        self.assertTrue(any("watchdog confirmation failed" in e for e in result["errors"]))
        self.assertIn("break-glass watchdog not confirmed", self.api.statuses[-1]["description"])
        self.assertEqual(self.api.statuses[-1]["state"], "failure")
        self.assertEqual(self.api.statuses[-1]["sha"], HEAD)
        self.assertEqual(len(self.api.workflow_dispatches), 1)
        self.assertFalse(any(s["state"] == "success" for s in self.api.statuses))

    def test_initial_dispatch_does_not_confirm_old_failed_or_cancelled_run(self):
        for conclusion in ("failure", "cancelled"):
            with self.subTest(conclusion=conclusion):
                self.api = FakeGitHubAPI(self.policy)
                exception = self.add_valid_break_glass()
                key = publish_policy.break_glass_watchdog_key(
                    17, HEAD, exception["expires_at"], exception
                )
                self.api.add_watchdog_run(
                    17,
                    HEAD,
                    key,
                    1,
                    status="completed",
                    conclusion=conclusion,
                    run_id=8100,
                )
                self.api.dispatch_creates_run = False
                rc, out, err, result = self.call_main(
                    publish_policy, "pull_request_review", {"pull_request": {"number": 17}}
                )
                self.assertEqual(rc, 1, out + err)
                self.assertEqual(result["results"][0]["state"], "failure")
                self.assertEqual(result["results"][0]["watchdog"], "not_confirmed")
                self.assertTrue(
                    any(
                        "watchdog confirmation failed" in e
                        and "watchdog_run_not_visible" in e
                        for e in result["errors"]
                    )
                )
                self.assertEqual(len(self.api.workflow_dispatches), 1)
                self.assertFalse(any(s["state"] == "success" for s in self.api.statuses))
                self.assertEqual(self.api.statuses[-1]["state"], "failure")
                self.assertEqual(self.api.statuses[-1]["sha"], HEAD)

    def test_initial_dispatch_confirms_new_run_when_old_failed_or_cancelled_present(self):
        for conclusion in ("failure", "cancelled"):
            with self.subTest(conclusion=conclusion):
                self.api = FakeGitHubAPI(self.policy)
                exception = self.add_valid_break_glass()
                key = publish_policy.break_glass_watchdog_key(
                    17, HEAD, exception["expires_at"], exception
                )
                self.api.add_watchdog_run(
                    17,
                    HEAD,
                    key,
                    1,
                    status="completed",
                    conclusion=conclusion,
                    run_id=8100,
                )
                rc, out, err, result = self.call_main(
                    publish_policy, "pull_request_review", {"pull_request": {"number": 17}}
                )
                self.assertEqual(rc, 0, out + err)
                self.assertEqual(result["results"][0]["state"], "success")
                self.assertEqual(result["results"][0]["watchdog"], "dispatch_required")
                self.assertEqual(len(self.api.workflow_dispatches), 1)
                new_runs = [
                    run for run in self.api.watchdog_runs if int(run["id"]) != 8100
                ]
                self.assertEqual(len(new_runs), 1)
                self.assertEqual(new_runs[0]["status"], "queued")
                self.assertTrue(
                    any(
                        status["state"] == "success" and status["sha"] == HEAD
                        for status in self.api.statuses
                    )
                )

    def test_dispatch_omitted_old_active_watcher_new_not_visible_fails_closed(self):
        api, old_run, descriptor = self.seed_omitted_old_active_watcher()
        api.dispatch_creates_run = False
        sleeps = []
        direct = publish_policy.dispatch_and_confirm_watchdog(
            api,
            self.policy,
            descriptor,
            sleep_fn=sleeps.append,
            max_attempts=2,
        )
        self.assertFalse(direct["confirmed"])
        self.assertFalse(direct["existing"])
        self.assertIsNone(direct["run_id"])
        self.assertEqual(direct["error"], "watchdog_run_not_visible")
        self.assertEqual(sleeps, [2.0])
        self.assertEqual(len(api.workflow_dispatches), 1)
        self.assertEqual(len(api.watchdog_runs), 1)
        self.assertEqual(api.watchdog_runs[0]["id"], old_run["id"])
        self.assertEqual(api.watchdog_runs[0]["status"], "completed")
        self.assertEqual(api.watchdog_runs[0]["conclusion"], "failure")
        self.assertEqual(api.statuses, [])
        self.assertFalse(
            any(
                old_run["id"] in call.get("returned_ids", [])
                for call in api.watchdog_query_calls
            )
        )

        api, old_run, _descriptor = self.seed_omitted_old_active_watcher()
        api.dispatch_creates_run = False
        rc, out, err, result = self.call_main(
            publish_policy, "pull_request_review", {"pull_request": {"number": 17}}
        )
        self.assertEqual(rc, 1, out + err)
        self.assertEqual(result["results"][0]["state"], "failure")
        self.assertEqual(result["results"][0]["watchdog"], "not_confirmed")
        self.assertTrue(
            any(
                "watchdog confirmation failed" in error
                and "watchdog_run_not_visible" in error
                for error in result["errors"]
            )
        )
        self.assertEqual(len(api.workflow_dispatches), 1)
        self.assertTrue(api.statuses)
        self.assertTrue(all(status["sha"] == HEAD for status in api.statuses))
        self.assertFalse(any(status["state"] == "success" for status in api.statuses))
        self.assertEqual(api.statuses[-1]["state"], "failure")
        self.assertIn(
            "blocked: break-glass watchdog not confirmed",
            api.statuses[-1]["description"],
        )
        self.assertFalse(
            any(
                old_run["id"] in call.get("returned_ids", [])
                for call in api.watchdog_query_calls
            )
        )
        calls = list(api.calls)
        dispatch_index = next(
            index
            for index, (method, path) in enumerate(calls)
            if method == "POST" and path.endswith("/dispatches")
        )
        status_index = next(
            index
            for index, (method, path) in enumerate(calls)
            if index > dispatch_index
            and method == "POST"
            and "/statuses/" in path
        )
        confirm_gets = [
            path
            for method, path in calls[dispatch_index + 1 : status_index]
            if method == "GET" and "break-glass-watchdog.yml/runs" in path
        ]
        self.assertEqual(len(confirm_gets), 5)
        for path in confirm_gets:
            query = parse_qs(urlparse(path).query)
            self.assertEqual(query.get("event"), ["workflow_dispatch"])
            self.assertIn("created", query)
            self.assertNotIn("status", query)

    def test_dispatch_omitted_old_active_watcher_new_visible_confirms_only_new_run(self):
        api, old_run, descriptor = self.seed_omitted_old_active_watcher()
        sleeps = []
        direct = publish_policy.dispatch_and_confirm_watchdog(
            api,
            self.policy,
            descriptor,
            sleep_fn=sleeps.append,
            max_attempts=2,
        )
        new_runs = [run for run in api.watchdog_runs if run["id"] != old_run["id"]]
        self.assertEqual(len(new_runs), 1)
        new_id = int(new_runs[0]["id"])
        self.assertTrue(direct["confirmed"])
        self.assertFalse(direct["existing"])
        self.assertEqual(direct["run_id"], new_id)
        self.assertNotEqual(direct["run_id"], old_run["id"])
        self.assertEqual(sleeps, [])
        self.assertEqual(len(api.workflow_dispatches), 1)
        self.assertFalse(
            any(
                old_run["id"] in call.get("returned_ids", [])
                for call in api.watchdog_query_calls
            )
        )
        self.assertTrue(
            any(
                new_id in call.get("returned_ids", [])
                and "created" in call["filters"]
                and "status" not in call["filters"]
                for call in api.watchdog_query_calls
            )
        )

        api, old_run, _descriptor = self.seed_omitted_old_active_watcher()
        rc, out, err, result = self.call_main(
            publish_policy, "pull_request_review", {"pull_request": {"number": 17}}
        )
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["results"][0]["state"], "success")
        self.assertEqual(result["results"][0]["watchdog"], "dispatch_required")
        self.assertEqual(len(api.workflow_dispatches), 1)
        new_runs = [run for run in api.watchdog_runs if run["id"] != old_run["id"]]
        self.assertEqual(len(new_runs), 1)
        new_id = int(new_runs[0]["id"])
        self.assertEqual(new_runs[0]["status"], "queued")
        self.assertNotEqual(new_id, old_run["id"])
        success_statuses = [s for s in api.statuses if s["state"] == "success"]
        self.assertTrue(success_statuses)
        self.assertTrue(all(status["sha"] == HEAD for status in api.statuses))
        self.assertTrue(
            any(
                "break-glass until" in status["description"]
                for status in success_statuses
            )
        )
        self.assertFalse(
            any(
                old_run["id"] in call.get("returned_ids", [])
                for call in api.watchdog_query_calls
            )
        )
        self.assertTrue(
            any(
                new_id in call.get("returned_ids", [])
                and "created" in call["filters"]
                and "status" not in call["filters"]
                for call in api.watchdog_query_calls
            )
        )

    def test_queued_to_in_progress_omission_dispatch_dedupe_new_not_visible_fails_closed(self):
        api, old_run, descriptor, transition = self.seed_queued_in_progress_omitted_old_watcher(
            dispatch_creates_run=False
        )
        sleeps = []
        direct = publish_policy.dispatch_and_confirm_watchdog(
            api, self.policy, descriptor, sleep_fn=sleeps.append, max_attempts=2
        )
        self.assertFalse(direct["confirmed"])
        self.assertFalse(direct["existing"])
        self.assertIsNone(direct["run_id"])
        self.assertEqual(direct["error"], "watchdog_run_not_visible")
        self.assertEqual(sleeps, [2.0])
        self.assertEqual(len(api.workflow_dispatches), 1)
        self.assertEqual(len(api.watchdog_runs), 1)
        self.assertEqual(api.watchdog_runs[0]["id"], old_run["id"])
        self.assertEqual(api.statuses, [])
        self.assert_queued_transition_sequence(
            api, transition, old_run["id"], expected_cycles=2
        )

        api, old_run, _descriptor, transition = self.seed_queued_in_progress_omitted_old_watcher(
            dispatch_creates_run=False
        )
        rc, out, err, result = self.call_main(
            publish_policy, "pull_request_review", {"pull_request": {"number": 17}}
        )
        self.assertEqual(rc, 1, out + err)
        self.assertEqual(result["results"][0]["state"], "failure")
        self.assertEqual(result["results"][0]["watchdog"], "not_confirmed")
        self.assertTrue(
            any(
                "watchdog confirmation failed" in error
                and "watchdog_run_not_visible" in error
                for error in result["errors"]
            )
        )
        self.assertEqual(len(api.workflow_dispatches), 1)
        self.assertEqual(len(api.watchdog_runs), 1)
        self.assertEqual(api.watchdog_runs[0]["id"], old_run["id"])
        self.assertEqual(len(api.statuses), 1)
        status = api.statuses[0]
        self.assertEqual(status["sha"], HEAD)
        self.assertEqual(status["state"], "failure")
        self.assertEqual(status["context"], "security-policy")
        self.assertEqual(
            status["description"], "blocked: break-glass watchdog not confirmed"
        )
        self.assertFalse(any(item["state"] == "success" for item in api.statuses))
        self.assert_queued_transition_sequence(
            api, transition, old_run["id"], expected_cycles=2
        )

    def test_queued_to_in_progress_omission_dispatch_dedupe_new_visible_confirms_only_new(self):
        api, old_run, descriptor, transition = self.seed_queued_in_progress_omitted_old_watcher()
        sleeps = []
        direct = publish_policy.dispatch_and_confirm_watchdog(
            api, self.policy, descriptor, sleep_fn=sleeps.append, max_attempts=2
        )
        new_runs = [run for run in api.watchdog_runs if run["id"] != old_run["id"]]
        self.assertEqual(len(new_runs), 1)
        new_id = int(new_runs[0]["id"])
        self.assertTrue(direct["confirmed"])
        self.assertFalse(direct["existing"])
        self.assertEqual(direct["run_id"], new_id)
        self.assertNotEqual(direct["run_id"], old_run["id"])
        self.assertEqual(sleeps, [])
        self.assertEqual(len(api.workflow_dispatches), 1)
        self.assert_queued_transition_sequence(
            api, transition, old_run["id"], expected_cycles=2
        )
        self.assertTrue(
            any(new_id in call.get("returned_ids", []) for call in api.watchdog_query_calls)
        )
        self.assertFalse(
            any(
                old_run["id"] in call.get("returned_ids", [])
                for call in api.watchdog_query_calls
            )
        )
        self.assertEqual(api.statuses, [])

        api, old_run, _descriptor, transition = self.seed_queued_in_progress_omitted_old_watcher()
        rc, out, err, result = self.call_main(
            publish_policy, "pull_request_review", {"pull_request": {"number": 17}}
        )
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["results"][0]["state"], "success")
        self.assertEqual(result["results"][0]["watchdog"], "dispatch_required")
        self.assertEqual(len(api.workflow_dispatches), 1)
        new_runs = [run for run in api.watchdog_runs if run["id"] != old_run["id"]]
        self.assertEqual(len(new_runs), 1)
        new_id = int(new_runs[0]["id"])
        self.assertNotEqual(new_id, old_run["id"])
        self.assertEqual(len(api.statuses), 1)
        status = api.statuses[0]
        self.assertEqual(status["sha"], HEAD)
        self.assertEqual(status["state"], "success")
        self.assertEqual(status["context"], "security-policy")
        self.assertIn("break-glass until", status["description"])
        self.assertTrue(
            any(new_id in call.get("returned_ids", []) for call in api.watchdog_query_calls)
        )
        self.assert_queued_transition_sequence(
            api, transition, old_run["id"], expected_cycles=3
        )

    def test_queued_to_in_progress_omission_snapshot_confirmation_fails_closed(self):
        api, old_run, descriptor, transition = self.seed_queued_in_progress_omitted_old_watcher(
            dispatch_creates_run=False
        )
        sleeps = []
        direct = publish_policy.dispatch_and_confirm_watchdog(
            api,
            self.policy,
            descriptor,
            sleep_fn=sleeps.append,
            max_attempts=2,
            allow_existing=False,
        )
        self.assertFalse(direct["confirmed"])
        self.assertFalse(direct["existing"])
        self.assertIsNone(direct["run_id"])
        self.assertEqual(direct["error"], "watchdog_run_not_visible")
        self.assertEqual(sleeps, [2.0])
        self.assertEqual(len(api.workflow_dispatches), 1)
        self.assertEqual(api.statuses, [])
        self.assert_queued_transition_sequence(
            api, transition, old_run["id"], expected_cycles=1
        )
        calls = list(api.calls)
        dispatch_index = next(
            index
            for index, (method, path) in enumerate(calls)
            if method == "POST" and path.endswith("/dispatches")
        )
        pre_snapshot_queries = [
            path
            for method, path in calls[:dispatch_index]
            if method == "GET" and "break-glass-watchdog.yml/runs" in path
        ]
        self.assertEqual(len(pre_snapshot_queries), 6)
        post_poll_queries = [
            parse_qs(urlparse(path).query)
            for method, path in calls[dispatch_index + 1 :]
            if method == "GET" and "break-glass-watchdog.yml/runs" in path
        ]
        self.assertEqual(len(post_poll_queries), 2)
        for query in post_poll_queries:
            self.assertEqual(query.get("event"), ["workflow_dispatch"])
            self.assertIn("created", query)
            self.assertNotIn("status", query)
        self.assertFalse(
            any(
                old_run["id"] in call.get("returned_ids", [])
                for call in api.watchdog_query_calls
            )
        )

        api, old_run, _descriptor, transition = self.seed_queued_in_progress_omitted_old_watcher(
            dispatch_creates_run=False
        )
        rc, out, err, result = self.call_main(
            publish_policy, "pull_request_review", {"pull_request": {"number": 17}}
        )
        self.assertEqual(rc, 1, out + err)
        self.assertEqual(result["results"][0]["state"], "failure")
        self.assertEqual(result["results"][0]["watchdog"], "not_confirmed")
        self.assertEqual(len(api.workflow_dispatches), 1)
        self.assertEqual(len(api.watchdog_runs), 1)
        self.assertEqual(api.watchdog_runs[0]["id"], old_run["id"])
        self.assertEqual(len(api.statuses), 1)
        status = api.statuses[0]
        self.assertEqual(status["sha"], HEAD)
        self.assertEqual(status["state"], "failure")
        self.assertEqual(status["context"], "security-policy")
        self.assertEqual(
            status["description"], "blocked: break-glass watchdog not confirmed"
        )
        self.assertFalse(any(item["state"] == "success" for item in api.statuses))
        self.assert_queued_transition_sequence(
            api, transition, old_run["id"], expected_cycles=2
        )

    def test_queued_to_in_progress_omission_closed_or_moved_never_writes_old_sha(self):
        for case in ("closed", "head_moved"):
            for confirms_new in (True, False):
                with self.subTest(case=case, confirms_new=confirms_new):
                    api, old_run, _descriptor, transition = (
                        self.seed_queued_in_progress_omitted_old_watcher(
                            dispatch_creates_run=confirms_new
                        )
                    )
                    plan = publish_policy.build_plan(
                        api,
                        self.policy,
                        "pull_request_review",
                        {"pull_request": {"number": 17}},
                        common.iso_now(),
                        security_dir=SECURITY_DIR,
                    )
                    confirmations = publish_policy.dispatch_plan_confirmations(
                        api, self.policy, plan, sleep_fn=lambda _seconds: None
                    )
                    self.assertEqual(len(confirmations), 1)
                    if confirms_new:
                        self.assertTrue(confirmations[0]["confirmed"])
                        self.assertNotEqual(confirmations[0]["run_id"], old_run["id"])
                    else:
                        self.assertFalse(confirmations[0]["confirmed"])
                    self.assertEqual(len(api.workflow_dispatches), 1)
                    if case == "closed":
                        api.pulls[17]["state"] = "closed"
                    else:
                        api.pulls[17]["head"]["sha"] = OLD_HEAD
                    published = publish_policy.publish_plan(
                        api, self.policy, plan, confirmations
                    )
                    expected = (
                        "closed_pr_skipped"
                        if case == "closed"
                        else "stale_head_skipped"
                    )
                    self.assertEqual(published["results"][0]["publish"], expected)
                    self.assertEqual(api.statuses, [])
                    self.assert_queued_transition_sequence(
                        api, transition, old_run["id"]
                    )

    def test_staged_plan_dispatch_confirm_publish_order_and_exact_sha(self):
        exception = self.add_valid_break_glass()
        plan_path = Path(self.tmp.name) / "plan.json"
        gh_plan = Path(self.tmp.name) / "gh-plan.txt"
        rc, out, err, _ = self.call_main(
            publish_policy,
            "pull_request_review",
            {"pull_request": {"number": 17}},
            extra_args=["--mode", "plan", "--output-path", str(plan_path), "--github-output", str(gh_plan)],
        )
        self.assertEqual(rc, 0, out + err)
        plan = json.loads(plan_path.read_text(encoding="utf-8"))
        self.assertEqual(plan["schema"], "fleetsec.policy-plan.v1")
        self.assertEqual(len(plan["items"]), 1)
        self.assertEqual(plan["items"][0]["descriptor"]["watchdog_key"],
                         publish_policy.break_glass_watchdog_key(17, HEAD, exception["expires_at"], exception))
        gh_lines = dict(line.split("=", 1) for line in gh_plan.read_text(encoding="utf-8").splitlines())
        self.assertEqual(gh_lines["has_watchdog"], "true")
        self.assertEqual(json.loads(gh_lines["policy_plan"]), plan)
        self.assertEqual(self.api.statuses, [])
        self.assertEqual(self.api.workflow_dispatches, [])

        confirmations_path = Path(self.tmp.name) / "confirmations.json"
        gh_confirm = Path(self.tmp.name) / "gh-confirm.txt"
        rc, out, err, _ = self.call_main(
            publish_policy,
            "pull_request_review",
            {"pull_request": {"number": 17}},
            extra_args=[
                "--mode",
                "dispatch",
                "--plan-file",
                str(plan_path),
                "--output-path",
                str(confirmations_path),
                "--github-output",
                str(gh_confirm),
            ],
        )
        self.assertEqual(rc, 0, out + err)
        confirmations = json.loads(confirmations_path.read_text(encoding="utf-8"))["confirmations"]
        self.assertEqual(len(confirmations), 1)
        self.assertTrue(confirmations[0]["confirmed"])
        self.assertEqual(len(self.api.workflow_dispatches), 1)
        self.assertEqual(self.api.statuses, [])
        gh_confirm_lines = dict(line.split("=", 1) for line in gh_confirm.read_text(encoding="utf-8").splitlines())
        self.assertEqual(json.loads(gh_confirm_lines["policy_confirmations"]), confirmations)

        result_path = Path(self.tmp.name) / "publish.json"
        rc, out, err, _ = self.call_main(
            publish_policy,
            "pull_request_review",
            {"pull_request": {"number": 17}},
            extra_args=[
                "--mode",
                "publish",
                "--plan-file",
                str(plan_path),
                "--confirmations-file",
                str(confirmations_path),
                "--output-path",
                str(result_path),
            ],
        )
        self.assertEqual(rc, 0, out + err)
        published = json.loads(result_path.read_text(encoding="utf-8"))
        self.assertEqual(published["results"][0]["state"], "success")
        self.assertEqual(len(self.api.statuses), 1)
        self.assertEqual(self.api.statuses[0]["state"], "success")
        self.assertEqual(self.api.statuses[0]["sha"], HEAD)

    def test_publish_without_confirmation_downgrades_break_glass_green_to_failure(self):
        self.add_valid_break_glass()
        plan = publish_policy.build_plan(
            self.api,
            self.policy,
            "pull_request_review",
            {"pull_request": {"number": 17}},
            common.iso_now(),
            security_dir=SECURITY_DIR,
        )
        published = publish_policy.publish_plan(self.api, self.policy, plan, [])
        self.assertEqual(published["results"][0]["state"], "failure")
        self.assertEqual(published["results"][0]["watchdog"], "not_confirmed")
        self.assertEqual(self.api.statuses[-1]["state"], "failure")
        self.assertIn("break-glass watchdog not confirmed", self.api.statuses[-1]["description"])
        self.assertEqual(self.api.statuses[-1]["sha"], HEAD)

    def test_dispatch_failure_for_one_pr_does_not_block_other_pr_or_its_green(self):
        other_head = "c" * 40
        ex17 = self.add_valid_break_glass(pr_number=17, run_id=1000, issue_number=500)
        ex18 = self.add_valid_break_glass(pr_number=18, sha=other_head, run_id=2000, issue_number=501)
        key17 = publish_policy.break_glass_watchdog_key(17, HEAD, ex17["expires_at"], ex17)
        key18 = publish_policy.break_glass_watchdog_key(18, other_head, ex18["expires_at"], ex18)
        self.api.dispatch_fail_keys.add(key17)
        rc, out, err, result = self.call_main(publish_policy, "schedule", {})
        self.assertEqual(rc, 1, out + err)
        self.assertTrue(any("watchdog confirmation failed for PR 17" in e for e in result["errors"]))
        states = {entry.get("pr"): entry["state"] for entry in result["results"] if entry.get("pr") is not None}
        self.assertEqual(states[17], "failure")
        self.assertEqual(states[18], "success")
        failure_statuses = [s for s in self.api.statuses if s["state"] == "failure"]
        success_statuses = [s for s in self.api.statuses if s["state"] == "success"]
        self.assertTrue(failure_statuses and "not confirmed" in failure_statuses[-1]["description"])
        self.assertEqual(failure_statuses[-1]["sha"], HEAD)
        self.assertTrue(success_statuses and "break-glass until" in success_statuses[-1]["description"])
        self.assertEqual(success_statuses[-1]["sha"], other_head)
        self.assertEqual(len(self.api.workflow_dispatches), 1)
        self.assertEqual(self.api.workflow_dispatches[0]["inputs"]["watchdog_key"], key18)

    def test_schedule_evaluation_error_on_one_pr_does_not_block_dispatch_for_other(self):
        self.add_valid_break_glass(pr_number=17, run_id=1000, issue_number=500)
        self.add_valid_break_glass(pr_number=18, run_id=2000, issue_number=501)
        self.api.fail("GET", "/pulls/17")
        rc, out, err, result = self.call_main(publish_policy, "schedule", {})
        self.assertEqual(rc, 1, out + err)
        error_entries = [e for e in result["results"] if e.get("publish") == "error"]
        self.assertTrue(any(e.get("pr") == 17 for e in error_entries))
        self.assertTrue(any("schedule pr 17 handler failed" in e for e in result["errors"]))
        successes = [s for s in self.api.statuses if s["state"] == "success"]
        self.assertEqual(len(successes), 1)
        self.assertEqual(successes[0]["sha"], HEAD)
        self.assertEqual(len(self.api.workflow_dispatches), 1)
        self.assertEqual(self.api.workflow_dispatches[0]["inputs"]["pr_number"], "18")

    def test_plan_error_for_one_pr_returns_zero_and_other_pr_dispatches_and_publishes(self):
        other_head = "d" * 40
        self.add_valid_break_glass(pr_number=17, run_id=1000, issue_number=500)
        ex18 = self.add_valid_break_glass(pr_number=18, sha=other_head, run_id=2000, issue_number=501)
        real_find = publish_policy.find_latest_scan_run

        def flaky_find(client, policy, pr):
            if int(pr["number"]) == 17:
                raise RuntimeError("simulated evaluation boom")
            return real_find(client, policy, pr)

        plan_path = Path(self.tmp.name) / "plan.json"
        gh_plan = Path(self.tmp.name) / "gh-plan.txt"
        summary_path = Path(self.tmp.name) / "summary.md"
        with mock.patch.object(publish_policy, "find_latest_scan_run", side_effect=flaky_find):
            with mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary_path)}):
                rc, out, err, _ = self.call_main(
                    publish_policy,
                    "schedule",
                    {},
                    extra_args=["--mode", "plan", "--output-path", str(plan_path), "--github-output", str(gh_plan)],
                )
        self.assertEqual(rc, 0, out + err)
        self.assertIn("::warning title=Security policy plan error::", out)
        self.assertIn("Security policy plan errors", summary_path.read_text(encoding="utf-8"))
        plan = json.loads(plan_path.read_text(encoding="utf-8"))
        self.assertTrue(any("schedule pr 17 handler failed" in e for e in plan["errors"]))
        items = plan["items"]
        failure_item = next(i for i in items if i.get("kind") == "decision" and i.get("pr") == 17)
        self.assertEqual(failure_item["state"], "failure")
        self.assertEqual(failure_item["sha"], HEAD)
        self.assertIn("policy evaluation failed", failure_item["description"])
        success_item = next(i for i in items if i.get("kind") == "decision" and i.get("pr") == 18)
        self.assertEqual(success_item["state"], "success")
        self.assertEqual(success_item["descriptor"]["watchdog_key"],
                         publish_policy.break_glass_watchdog_key(18, other_head, ex18["expires_at"], ex18))

        confirmations_path = Path(self.tmp.name) / "confirmations.json"
        rc, out, err, _ = self.call_main(
            publish_policy,
            "schedule",
            {},
            extra_args=[
                "--mode", "dispatch", "--plan-file", str(plan_path),
                "--output-path", str(confirmations_path),
            ],
        )
        self.assertEqual(rc, 0, out + err)
        confirmations = json.loads(confirmations_path.read_text(encoding="utf-8"))["confirmations"]
        self.assertEqual(len(confirmations), 1)
        self.assertTrue(confirmations[0]["confirmed"])
        self.assertEqual(len(self.api.workflow_dispatches), 1)
        self.assertEqual(self.api.workflow_dispatches[0]["inputs"]["pr_number"], "18")
        self.assertEqual(self.api.statuses, [])

        result_path = Path(self.tmp.name) / "publish.json"
        rc, out, err, _ = self.call_main(
            publish_policy,
            "schedule",
            {},
            extra_args=[
                "--mode", "publish", "--plan-file", str(plan_path),
                "--confirmations-file", str(confirmations_path),
                "--output-path", str(result_path),
            ],
        )
        self.assertEqual(rc, 1, out + err)
        published = json.loads(result_path.read_text(encoding="utf-8"))
        self.assertTrue(any("schedule pr 17 handler failed" in e for e in published["errors"]))
        states = {entry.get("pr"): entry for entry in published["results"] if entry.get("pr") is not None}
        self.assertEqual(states[17]["state"], "failure")
        self.assertEqual(states[17]["publish"], "published")
        self.assertEqual(states[18]["state"], "success")
        self.assertEqual(states[18]["publish"], "published")
        failure_statuses = [s for s in self.api.statuses if s["state"] == "failure"]
        success_statuses = [s for s in self.api.statuses if s["state"] == "success"]
        self.assertEqual(failure_statuses[-1]["sha"], HEAD)
        self.assertIn("policy evaluation failed", failure_statuses[-1]["description"])
        self.assertEqual(success_statuses[-1]["sha"], other_head)

    def test_publish_stage_missing_plan_fails_visible(self):
        result_path = Path(self.tmp.name) / "publish.json"
        rc, out, err, _ = self.call_main(
            publish_policy,
            "pull_request_review",
            {"pull_request": {"number": 17}},
            extra_args=["--mode", "publish", "--output-path", str(result_path)],
        )
        self.assertEqual(rc, 1)
        result = json.loads(result_path.read_text(encoding="utf-8"))
        self.assertTrue(any("policy plan missing" in e for e in result["errors"]))
        self.assertEqual(self.api.statuses, [])

    def test_plan_mode_unsupported_event_returns_zero_with_visible_errors(self):
        plan_path = Path(self.tmp.name) / "plan.json"
        summary_path = Path(self.tmp.name) / "summary.md"
        with mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary_path)}):
            rc, out, err, _ = self.call_main(
                publish_policy,
                "push",
                {},
                extra_args=["--mode", "plan", "--output-path", str(plan_path)],
            )
        self.assertEqual(rc, 0, out + err)
        self.assertIn("unsupported event: push", out)
        plan = json.loads(plan_path.read_text(encoding="utf-8"))
        self.assertIn("unsupported event: push", plan["errors"])
        self.assertIn("unsupported event: push", summary_path.read_text(encoding="utf-8"))

    def test_watchdog_lookup_error_prevents_dispatch_and_green(self):
        self.add_valid_break_glass()
        self.api.fail("GET", "break-glass-watchdog.yml/runs")
        rc, out, err, result = self.call_main(
            publish_policy, "pull_request_review", {"pull_request": {"number": 17}}
        )
        self.assertEqual(rc, 1, out + err)
        self.assertEqual(result["results"][0]["state"], "failure")
        self.assertIn("break-glass watchdog not confirmed", self.api.statuses[-1]["description"])
        self.assertEqual(self.api.statuses[-1]["state"], "failure")
        self.assertEqual(self.api.statuses[-1]["sha"], HEAD)
        self.assertEqual(self.api.workflow_dispatches, [])
        self.assertFalse(any(s["state"] == "success" for s in self.api.statuses))
        self.assertTrue(any("active_lookup_failed" in e for e in result["errors"]))

    def test_closed_pr_or_moved_head_never_writes_old_sha(self):
        with self.subTest("closed"):
            self.api = FakeGitHubAPI(self.policy)
            self.add_valid_break_glass()
            plan = publish_policy.build_plan(
                self.api,
                self.policy,
                "pull_request_review",
                {"pull_request": {"number": 17}},
                common.iso_now(),
                security_dir=SECURITY_DIR,
            )
            confirmations = publish_policy.dispatch_plan_confirmations(self.api, self.policy, plan)
            self.assertTrue(confirmations[0]["confirmed"])
            self.api.pulls[17]["state"] = "closed"
            published = publish_policy.publish_plan(self.api, self.policy, plan, confirmations)
            self.assertEqual(published["results"][0]["publish"], "closed_pr_skipped")
            self.assertEqual(self.api.statuses, [])
        with self.subTest("head_moved"):
            self.api = FakeGitHubAPI(self.policy)
            self.add_valid_break_glass()
            plan = publish_policy.build_plan(
                self.api,
                self.policy,
                "pull_request_review",
                {"pull_request": {"number": 17}},
                common.iso_now(),
                security_dir=SECURITY_DIR,
            )
            confirmations = publish_policy.dispatch_plan_confirmations(self.api, self.policy, plan)
            self.api.pulls[17]["head"]["sha"] = OLD_HEAD
            published = publish_policy.publish_plan(self.api, self.policy, plan, confirmations)
            self.assertEqual(published["results"][0]["publish"], "stale_head_skipped")
            self.assertEqual(self.api.statuses, [])

    def test_closed_pr_and_stale_pr_do_not_dispatch_watchdog(self):
        self.add_valid_break_glass()
        self.api.pulls[17]["state"] = "closed"
        rc, out, err, result = self.call_main(
            publish_policy, "pull_request_review", {"pull_request": {"number": 17}}
        )
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(result["results"][0]["publish"], "closed_pr_skipped")
        self.assertEqual(result["watchdog_dispatches"], [])
        self.assertEqual(self.api.workflow_dispatches, [])


    def test_pull_request_review_confirms_watchdog_run_on_later_page(self):
        exception = self.add_valid_break_glass()
        expected_key = publish_policy.break_glass_watchdog_key(
            17, HEAD, exception["expires_at"], exception
        )
        for index in range(150):
            self.api.add_watchdog_run(
                17,
                HEAD,
                "d" * 32,
                1,
                status="completed",
                conclusion="success",
                run_id=700000 + index,
                head_branch="develop",
            )
        rc, out, err, result = self.call_main(
            publish_policy, "pull_request_review", {"pull_request": {"number": 17}}
        )
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(result["errors"], [])
        self.assertEqual(result["results"][0]["state"], "success")
        self.assertEqual(result["results"][0]["watchdog"], "dispatch_required")
        self.assertEqual(len(self.api.workflow_dispatches), 1)
        self.assertEqual(
            self.api.workflow_dispatches[0]["inputs"]["watchdog_key"], expected_key
        )
        new_runs = [run for run in self.api.watchdog_runs if int(run["id"]) == 9000]
        self.assertEqual(len(new_runs), 1)
        self.assertTrue(
            any(
                status["state"] == "success" and status["sha"] == HEAD
                for status in self.api.statuses
            )
        )

    def test_pull_request_review_inventory_errors_fail_closed_without_dispatch(self):
        for case in ("malformed_page2", "damaged_record"):
            with self.subTest(case=case):
                self.api = FakeGitHubAPI(self.policy)
                self.add_valid_break_glass()
                if case == "malformed_page2":
                    for index in range(150):
                        self.api.add_watchdog_run(
                            17,
                            HEAD,
                            "d" * 32,
                            1,
                            status="completed",
                            conclusion="success",
                            run_id=700000 + index,
                            head_branch="develop",
                        )
                    self.api.watchdog_page_responses[2] = {}
                    expected = "invalid watchdog runs response on page 2"
                else:
                    self.api.add_watchdog_run(
                        17,
                        HEAD,
                        "d" * 32,
                        1,
                        status="completed",
                        conclusion=None,
                        run_id=700000,
                        head_branch="develop",
                    )
                    expected = "run_identity_incomplete"
                rc, out, err, result = self.call_main(
                    publish_policy,
                    "pull_request_review",
                    {"pull_request": {"number": 17}},
                )
                self.assertEqual(rc, 1, out + err)
                self.assertEqual(result["results"][0]["state"], "failure")
                self.assertEqual(result["results"][0]["watchdog"], "not_confirmed")
                self.assertTrue(any(expected in error for error in result["errors"]))
                self.assertEqual(self.api.workflow_dispatches, [])
                self.assertFalse(
                    any(
                        method == "POST" and path.endswith("/dispatches")
                        for method, path in self.api.calls
                    )
                )
                self.assertEqual(self.api.statuses[-1]["state"], "failure")
                self.assertEqual(self.api.statuses[-1]["sha"], HEAD)
                self.assertFalse(
                    any(status["state"] == "success" for status in self.api.statuses)
                )


class PublishMediumMainTests(PublisherMainCase):
    def test_workflow_run_creates_updates_and_reopens_issue(self):
        self.add_pr_and_run(2000, HEAD, event="pull_request", medium_findings=[MEDIUM_FINDING])
        rc, out, err, _ = self.call_main(publish_medium_issues, "workflow_run", {"workflow_run": {"id": 2000}})
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(len(self.api.issues), 1)
        issue = next(iter(self.api.issues.values()))
        number = issue["number"]
        self.assertEqual(issue["state"], "open")
        self.assertIn("runs/2000", issue["body"])
        self.assertIn("fleetsec-security:medium:", issue["body"])

        self.api.register_scan_run(2001, HEAD, event="pull_request", medium_findings=[MEDIUM_FINDING])
        rc, out, err, _ = self.call_main(publish_medium_issues, "workflow_run", {"workflow_run": {"id": 2001}})
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(len(self.api.issues), 1)
        self.assertIn("runs/2001", self.api.issues[number]["body"])
        self.assertEqual(self.api.comments[number], [])

        self.api.issues[number]["state"] = "closed"
        self.api.register_scan_run(2002, HEAD, event="pull_request", medium_findings=[MEDIUM_FINDING])
        rc, out, err, _ = self.call_main(publish_medium_issues, "workflow_run", {"workflow_run": {"id": 2002}})
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(len(self.api.issues), 1)
        self.assertEqual(self.api.issues[number]["state"], "open")
        self.assertIn("runs/2002", self.api.issues[number]["body"])
        self.assertEqual(len(self.api.comments[number]), 1)
        self.assertIn("Reopened automatically", self.api.comments[number][0]["body"])

    def test_schedule_reconciliation_current_head_only_and_idempotent(self):
        self.api.add_pr(17, HEAD)
        self.api.register_scan_run(2010, OLD_HEAD, medium_findings=[MEDIUM_FINDING])
        self.api.register_scan_run(2011, HEAD, medium_findings=[MEDIUM_FINDING])
        rc, out, err, _ = self.call_main(publish_medium_issues, "schedule", {})
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(len(self.api.issues), 1)
        number = next(iter(self.api.issues))
        self.assertIn("runs/2011", self.api.issues[number]["body"])
        self.assertNotIn("runs/2010", self.api.issues[number]["body"])
        calls_before = list(self.api.calls)
        rc, out, err, _ = self.call_main(publish_medium_issues, "schedule", {})
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(len(self.api.issues), 1)
        self.assertIn("runs/2011", self.api.issues[number]["body"])
        self.assertEqual(self.api.comments[number], [])
        self.assertFalse(any(method == "PATCH" for method, _ in self.api.calls[len(calls_before) :]))

    def test_schedule_recovers_push_main_run(self):
        self.api.branch_heads["main"] = HEAD
        self.api.register_scan_run(2020, HEAD, event="push", head_branch="main", medium_findings=[MEDIUM_FINDING])
        rc, out, err, _ = self.call_main(publish_medium_issues, "schedule", {})
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(len(self.api.issues), 1)
        issue = next(iter(self.api.issues.values()))
        self.assertIn("runs/2020", issue["body"])
        self.assertNotIn("Pull request", issue["body"])

    def test_workflow_run_no_findings_and_stale_run_do_not_create_issue(self):
        self.add_pr_and_run(2000, HEAD, event="pull_request")
        rc, out, err, _ = self.call_main(publish_medium_issues, "workflow_run", {"workflow_run": {"id": 2000}})
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(self.api.issues, {})
        self.api.pulls[17]["head"]["sha"] = OLD_HEAD
        self.api.register_scan_run(2001, HEAD, event="pull_request", medium_findings=[MEDIUM_FINDING])
        rc, out, err, _ = self.call_main(publish_medium_issues, "workflow_run", {"workflow_run": {"id": 2001}})
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(self.api.issues, {})

    def test_workflow_run_missing_zap_artifact_fails_visible(self):
        self.add_pr_and_run(2005, HEAD, event="pull_request", medium_findings=[MEDIUM_FINDING], include_artifacts=False)
        rc, out, err, _ = self.call_main(publish_medium_issues, "workflow_run", {"workflow_run": {"id": 2005}})
        self.assertEqual(rc, 1)
        self.assertIn("medium publisher failed", err)
        self.assertEqual(self.api.issues, {})

    def test_workflow_run_stale_pr_before_publish_and_api_failure(self):
        self.add_pr_and_run(2000, HEAD, event="pull_request", medium_findings=[MEDIUM_FINDING])
        self.api.pr_get_head_override[17] = [OLD_HEAD]
        rc, out, err, _ = self.call_main(publish_medium_issues, "workflow_run", {"workflow_run": {"id": 2000}})
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(self.api.issues, {})

        api2 = FakeGitHubAPI(self.policy)
        api2.add_pr(17, HEAD)
        api2.register_scan_run(2001, HEAD, event="pull_request", medium_findings=[MEDIUM_FINDING])
        api2.fail("POST", "/issues")
        self.api = api2
        rc, out, err, _ = self.call_main(publish_medium_issues, "workflow_run", {"workflow_run": {"id": 2001}})
        self.assertEqual(rc, 1)
        self.assertIn("medium publisher failed", err)
        self.assertEqual(self.api.issues, {})

    def test_unsupported_event_and_untrusted_manual_scan_do_not_publish(self):
        rc, out, err, _ = self.call_main(
            publish_medium_issues, "pull_request_review", {"pull_request": {"number": 17}}
        )
        self.assertEqual(rc, 0)
        self.assertIn("only runs on workflow_run or schedule", out)
        self.api.register_scan_run(2000, HEAD, event="workflow_dispatch", head_branch="main")
        rc, out, err, _ = self.call_main(publish_medium_issues, "workflow_run", {"workflow_run": {"id": 2000}})
        self.assertEqual(rc, 1, out + err)
        self.assertIn("untrusted workflow event", err)
        self.assertNotIn("unsupported_source_event_skipped", out)
        self.assertEqual(self.api.issues, {})


class PublishCriticalMainTests(PublisherMainCase):
    def test_workflow_run_creates_updates_and_reopens_issue(self):
        self.add_pr_and_run(3000, HEAD, event="pull_request", high_findings=[HIGH_FINDING])
        rc, out, err, _ = self.call_main(publish_critical_issues, "workflow_run", {"workflow_run": {"id": 3000}})
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(len(self.api.issues), 1)
        issue = next(iter(self.api.issues.values()))
        number = issue["number"]
        self.assertEqual(issue["state"], "open")
        self.assertIn("fleetsec-security:critical:pr-17", issue["body"])
        self.assertIn("runs/3000", issue["body"])

        self.api.register_scan_run(3001, HEAD, event="pull_request", high_findings=[HIGH_FINDING])
        rc, out, err, _ = self.call_main(publish_critical_issues, "workflow_run", {"workflow_run": {"id": 3001}})
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(len(self.api.issues), 1)
        self.assertIn("runs/3001", self.api.issues[number]["body"])
        self.assertEqual(self.api.comments[number], [])

        self.api.issues[number]["state"] = "closed"
        self.api.register_scan_run(3002, HEAD, event="pull_request", high_findings=[HIGH_FINDING])
        rc, out, err, _ = self.call_main(publish_critical_issues, "workflow_run", {"workflow_run": {"id": 3002}})
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(self.api.issues[number]["state"], "open")
        self.assertIn("runs/3002", self.api.issues[number]["body"])
        self.assertEqual(len(self.api.comments[number]), 1)
        self.assertIn("Reopened automatically", self.api.comments[number][0]["body"])

    def test_schedule_reconciliation_current_head_only_and_idempotent(self):
        self.api.add_pr(17, HEAD)
        self.api.register_scan_run(3010, OLD_HEAD, high_findings=[HIGH_FINDING])
        self.api.register_scan_run(3011, HEAD, high_findings=[HIGH_FINDING])
        rc, out, err, _ = self.call_main(publish_critical_issues, "schedule", {})
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(len(self.api.issues), 1)
        number = next(iter(self.api.issues))
        self.assertIn("runs/3011", self.api.issues[number]["body"])
        self.assertNotIn("runs/3010", self.api.issues[number]["body"])
        calls_before = len(self.api.calls)
        rc, out, err, _ = self.call_main(publish_critical_issues, "schedule", {})
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(len(self.api.issues), 1)
        self.assertEqual(self.api.comments[number], [])
        self.assertFalse(any(method == "PATCH" for method, _ in self.api.calls[calls_before:]))

    def test_schedule_recovers_push_main_run(self):
        self.api.branch_heads["main"] = HEAD
        self.api.register_scan_run(3020, HEAD, event="push", head_branch="main", high_findings=[HIGH_FINDING])
        rc, out, err, _ = self.call_main(publish_critical_issues, "schedule", {})
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(len(self.api.issues), 1)
        issue = next(iter(self.api.issues.values()))
        self.assertIn("runs/3020", issue["body"])
        self.assertIn("fleetsec-security:critical:commit-", issue["body"])

    def test_workflow_run_no_findings_and_stale_run_do_not_create_issue(self):
        self.add_pr_and_run(3000, HEAD, event="pull_request")
        rc, out, err, _ = self.call_main(publish_critical_issues, "workflow_run", {"workflow_run": {"id": 3000}})
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(self.api.issues, {})
        self.api.pulls[17]["head"]["sha"] = OLD_HEAD
        self.api.register_scan_run(3001, HEAD, event="pull_request", high_findings=[HIGH_FINDING])
        rc, out, err, _ = self.call_main(publish_critical_issues, "workflow_run", {"workflow_run": {"id": 3001}})
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(self.api.issues, {})

    def test_workflow_run_missing_zap_artifact_does_not_create_issue(self):
        self.add_pr_and_run(3005, HEAD, event="pull_request", high_findings=[HIGH_FINDING], include_artifacts=False)
        rc, out, err, _ = self.call_main(publish_critical_issues, "workflow_run", {"workflow_run": {"id": 3005}})
        self.assertEqual(rc, 0, out + err)
        self.assertIn("no_blocking_findings", out)
        self.assertEqual(self.api.issues, {})

    def test_workflow_run_stale_pr_before_publish_and_api_failure(self):
        self.add_pr_and_run(3000, HEAD, event="pull_request", high_findings=[HIGH_FINDING])
        self.api.pr_get_head_override[17] = [OLD_HEAD]
        rc, out, err, _ = self.call_main(publish_critical_issues, "workflow_run", {"workflow_run": {"id": 3000}})
        self.assertEqual(rc, 0, out + err)
        self.assertEqual(self.api.issues, {})

        api2 = FakeGitHubAPI(self.policy)
        api2.add_pr(17, HEAD)
        api2.register_scan_run(3001, HEAD, event="pull_request", high_findings=[HIGH_FINDING])
        api2.fail("POST", "/issues")
        self.api = api2
        rc, out, err, _ = self.call_main(publish_critical_issues, "workflow_run", {"workflow_run": {"id": 3001}})
        self.assertEqual(rc, 1)
        self.assertIn("critical publisher failed", err)
        self.assertEqual(self.api.issues, {})

    def test_unsupported_event_and_untrusted_manual_scan_do_not_publish(self):
        rc, out, err, _ = self.call_main(
            publish_critical_issues, "pull_request_review", {"pull_request": {"number": 17}}
        )
        self.assertEqual(rc, 0)
        self.assertIn("only runs on workflow_run or schedule", out)
        self.api.register_scan_run(3000, HEAD, event="workflow_dispatch", head_branch="main")
        rc, out, err, _ = self.call_main(publish_critical_issues, "workflow_run", {"workflow_run": {"id": 3000}})
        self.assertEqual(rc, 1, out + err)
        self.assertIn("untrusted workflow event", err)
        self.assertNotIn("unsupported_source_event_skipped", out)
        self.assertEqual(self.api.issues, {})


if __name__ == "__main__":
    unittest.main()
