#!/usr/bin/env python3
"""Deterministic tests for break-glass watchdog, closeout, dispatch and supervisor."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

SECURITY_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SECURITY_DIR))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import break_glass_watchdog  # noqa: E402
import common  # noqa: E402
import publish_policy  # noqa: E402
from publisher_main_support import FakeClock, FakeGitHubAPI  # noqa: E402

HEAD = "a" * 40
MOVED_HEAD = "b" * 40
HIGH_FINDING = {
    "id": "zap:40018:GET:/api/v1/vehicles",
    "rule": "40018:High finding",
    "path": "GET /api/v1/vehicles",
    "message": "high finding",
}


class WatchdogTestCase(unittest.TestCase):
    def setUp(self):
        self.policy = common.load_policy(SECURITY_DIR)
        self.api = FakeGitHubAPI(self.policy)
        self.start_now = common.utcnow().replace(microsecond=0)
        self.clock = FakeClock(self.start_now)

    def iso(self, value):
        return value.isoformat().replace("+00:00", "Z")

    def seed(self, *, expires_in_seconds=6 * 3600, chunk=1, pr_number=17, sha=HEAD):
        self.api.add_pr(pr_number, sha)
        self.api.register_scan_run(1000 + pr_number, sha, event="pull_request", high_findings=[HIGH_FINDING])
        created_at = self.iso(self.start_now - timedelta(minutes=5))
        expires_at = self.iso(self.start_now + timedelta(seconds=expires_in_seconds))
        exception = {
            "schema": "fleetsec.break-glass.v1",
            "pull_request": pr_number,
            "created_at": created_at,
            "expires_at": expires_at,
            "critical_issue": 500,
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
        self.api.add_issue(500, "Critical break-glass finding", body, ["security/critical"])
        submitted_at = self.iso(self.start_now - timedelta(minutes=1))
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
        key = publish_policy.break_glass_watchdog_key(pr_number, sha, expires_at, exception)
        inputs = {
            "pr_number": pr_number,
            "head_sha": sha,
            "expires_at": expires_at,
            "watchdog_key": key,
            "chunk": chunk,
        }
        return exception, inputs

    def env_for(self, inputs):
        return {
            "WATCHDOG_PR_NUMBER": str(inputs["pr_number"]),
            "WATCHDOG_HEAD_SHA": inputs["head_sha"],
            "WATCHDOG_EXPIRES_AT": inputs["expires_at"],
            "WATCHDOG_KEY": inputs["watchdog_key"],
            "WATCHDOG_CHUNK": str(inputs["chunk"]),
        }

    def seed_success_status(self, sha=HEAD, created_at=None):
        self.api.statuses.append(
            {
                "id": 1,
                "sha": sha,
                "context": "security-policy",
                "state": "success",
                "description": "security gate passed via break-glass until previous",
                "target_url": "https://example.invalid/previous",
                "created_at": self.iso(created_at or (self.start_now - timedelta(hours=1))),
            }
        )

    def run_watch(self, inputs, *, current_run_id=None, sleep_fn=None):
        return break_glass_watchdog.run_watch(
            self.api,
            self.policy,
            inputs,
            now_fn=self.clock.now_fn,
            sleep_fn=sleep_fn or self.clock.sleep_fn,
            current_run_id=current_run_id,
        )

    def run_publish(self, inputs, *, reason=None):
        return break_glass_watchdog.run_publish(
            self.api,
            self.policy,
            inputs,
            now_fn=self.clock.now_fn,
            sleep_fn=self.clock.sleep_fn,
            reason=reason,
        )

    def run_finalize(self, inputs, *, watch_result, publish_result, chain_result, watch_action, watch_reason):
        return break_glass_watchdog.run_finalize(
            self.api,
            self.policy,
            inputs,
            watch_result=watch_result,
            publish_result=publish_result,
            chain_result=chain_result,
            watch_action=watch_action,
            watch_reason=watch_reason,
            now_fn=self.clock.now_fn,
            sleep_fn=self.clock.sleep_fn,
        )

    def run_supervise(self, run_id):
        return break_glass_watchdog.run_supervise(
            self.api,
            self.policy,
            event_name="workflow_run",
            event={"workflow_run": {"id": run_id}},
            now_fn=self.clock.now_fn,
            sleep_fn=self.clock.sleep_fn,
        )


class WatchdogKeyTests(WatchdogTestCase):
    def test_fingerprint_and_key_are_deterministic_and_exception_sensitive(self):
        exception = {
            "schema": "fleetsec.break-glass.v1",
            "pull_request": 17,
            "created_at": "2026-12-27T10:00:00Z",
            "expires_at": "2026-12-28T00:00:00Z",
            "critical_issue": 500,
            "authorized_findings": [HIGH_FINDING["id"]],
            "reason": "Emergency hotfix window",
            "risk_acceptance": "Compensating control approved",
        }
        fingerprint = publish_policy.exception_fingerprint(exception)
        self.assertEqual(len(fingerprint), 64)
        self.assertEqual(fingerprint, publish_policy.exception_fingerprint(dict(exception)))
        changed = dict(exception)
        changed["reason"] = "Different emergency window"
        self.assertNotEqual(fingerprint, publish_policy.exception_fingerprint(changed))

        key = publish_policy.break_glass_watchdog_key(17, HEAD, exception["expires_at"], exception)
        self.assertEqual(len(key), 32)
        self.assertEqual(
            key,
            publish_policy.break_glass_watchdog_key(17, HEAD, exception["expires_at"], dict(exception)),
        )
        self.assertNotEqual(
            key,
            publish_policy.break_glass_watchdog_key(17, HEAD, exception["expires_at"], changed),
        )
        self.assertNotEqual(
            key,
            publish_policy.break_glass_watchdog_key(18, HEAD, exception["expires_at"], exception),
        )
        title = publish_policy.watchdog_run_title(17, HEAD, key, 2)
        self.assertEqual(title, f"Break-glass watchdog pr=17 sha={HEAD} key={key} chunk=2")
        self.assertEqual(
            publish_policy.parse_watchdog_run_title(title),
            {"pr_number": 17, "head_sha": HEAD, "watchdog_key": key, "chunk": 2},
        )
        self.assertIsNone(publish_policy.parse_watchdog_run_title(f"Break-glass watchdog {key} chunk 2"))

    def test_invalid_inputs_return_2_without_api_calls(self):
        base_env = {
            "WATCHDOG_PR_NUMBER": "17",
            "WATCHDOG_HEAD_SHA": HEAD,
            "WATCHDOG_EXPIRES_AT": self.iso(self.start_now + timedelta(hours=1)),
            "WATCHDOG_KEY": "c" * 32,
            "WATCHDOG_CHUNK": "1",
        }
        invalid_cases = [
            {"WATCHDOG_PR_NUMBER": "0"},
            {"WATCHDOG_HEAD_SHA": "not-a-sha"},
            {"WATCHDOG_EXPIRES_AT": "2026-12-28T00:00:00+00:00"},
            {"WATCHDOG_KEY": "short"},
            {"WATCHDOG_CHUNK": "6"},
        ]
        for override in invalid_cases:
            env = dict(base_env)
            env.update(override)
            api = FakeGitHubAPI(self.policy)
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = break_glass_watchdog.main(
                    ["--mode", "watch", "--security-dir", str(SECURITY_DIR)],
                    client=api,
                    now_fn=self.clock.now_fn,
                    sleep_fn=lambda _s: None,
                    env=env,
                )
            self.assertEqual(rc, 2, override)
            payload = json.loads(stdout.getvalue())
            self.assertEqual(payload["action"], "invalid_input")
            self.assertTrue(payload["errors"])
            self.assertEqual(api.calls, [])
        with self.assertRaises(common.PipelineError):
            break_glass_watchdog.validate_inputs(
                dict(base_env, WATCHDOG_CHUNK="0"),
                int(self.policy["break_glass"]["watchdog"]["max_chunks"]),
            )


class WatchdogWatchTests(WatchdogTestCase):
    def test_expiring_soon_publishes_failure_without_chain(self):
        _exception, inputs = self.seed(expires_in_seconds=600)
        result = self.run_watch(inputs)
        self.assertEqual(result["action"], "publish_failure")
        self.assertIn("break-glass exception expired", result["reason"])
        self.assertEqual(result["sleep_seconds"], 600)
        self.assertEqual(self.clock.sleeps, [600])
        self.assertEqual(self.api.statuses, [])
        self.assertEqual(self.api.workflow_dispatches, [])
        self.assertEqual(self.api.watchdog_runs, [])

        self.seed_success_status()
        published = self.run_publish(inputs)
        self.assertEqual(published["action"], "published")
        self.assertEqual(published["outcome"], "published")
        self.assertEqual(published["state"], "failure")
        self.assertIn("break-glass exception expired", published["description"])
        self.assertEqual(len(self.api.statuses), 2)
        self.assertEqual(self.api.statuses[-1]["state"], "failure")
        self.assertEqual(self.api.statuses[-1]["sha"], HEAD)
        self.assertIn("break-glass exception expired", self.api.statuses[-1]["description"])

    def test_long_expiry_chains_next_chunk_after_330_minutes(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
        result = self.run_watch(inputs)
        self.assertEqual(result["action"], "chain")
        self.assertEqual(result["next_chunk"], 2)
        self.assertEqual(result["sleep_seconds"], 19800)
        self.assertEqual(self.clock.sleeps, [19800])
        self.assertEqual(self.api.statuses, [])
        self.assertEqual(self.api.workflow_dispatches, [])

    def test_chain_limit_publishes_failure_and_failure_is_written_on_exact_sha(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600, chunk=5)
        result = self.run_watch(inputs)
        self.assertEqual(result["action"], "publish_failure")
        self.assertEqual(result["reason"], "chain_limit")
        self.assertEqual(result["sleep_seconds"], 19800)
        self.assertNotIn("next_chunk", result)
        self.assertEqual(self.clock.sleeps, [19800])
        self.assertEqual(self.api.statuses, [])
        published = self.run_publish(inputs, reason="chain_limit")
        self.assertEqual(published["action"], "published")
        self.assertEqual(published["state"], "failure")
        self.assertIn("chain_limit", published["description"])
        self.assertEqual(self.api.statuses[-1]["state"], "failure")
        self.assertEqual(self.api.statuses[-1]["sha"], HEAD)
        self.assertIn("chain_limit", self.api.statuses[-1]["description"])
        self.assertEqual(self.api.workflow_dispatches, [])

    def test_head_moved_during_sleep_stops_without_publish_or_chain(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)

        def sleep_and_move(seconds):
            self.clock.sleeps.append(seconds)
            self.clock.now = self.clock.now + timedelta(seconds=float(seconds))
            self.api.pulls[17]["head"]["sha"] = MOVED_HEAD

        result = self.run_watch(inputs, current_run_id=9900, sleep_fn=sleep_and_move)
        self.assertEqual(result["action"], "stop")
        self.assertEqual(result["reason"], "head_moved")
        self.assertEqual(result["sleep_seconds"], 19800)
        self.assertEqual(self.api.statuses, [])
        self.assertEqual(self.api.workflow_dispatches, [])

    def test_revoked_approval_during_sleep_publishes_failure_without_chain(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)

        def sleep_and_revoke(seconds):
            self.clock.sleeps.append(seconds)
            self.clock.now = self.clock.now + timedelta(seconds=float(seconds))
            self.api.pr_reviews[17][0]["state"] = "DISMISSED"

        result = self.run_watch(inputs, sleep_fn=sleep_and_revoke)
        self.assertEqual(result["action"], "publish_failure")
        self.assertIn("break-glass invalid", result["reason"])
        self.assertEqual(result["sleep_seconds"], 19800)
        self.assertEqual(self.api.statuses, [])
        self.assertEqual(self.api.workflow_dispatches, [])

    def test_pr_closed_during_sleep_stops_without_publish_or_chain(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)

        def sleep_and_close(seconds):
            self.clock.sleeps.append(seconds)
            self.clock.now = self.clock.now + timedelta(seconds=float(seconds))
            self.api.pulls[17]["state"] = "closed"

        result = self.run_watch(inputs, sleep_fn=sleep_and_close)
        self.assertEqual(result["action"], "stop")
        self.assertEqual(result["reason"], "pr_not_open")
        self.assertEqual(result["sleep_seconds"], 19800)
        self.assertEqual(self.api.statuses, [])
        self.assertEqual(self.api.workflow_dispatches, [])

    def test_temporary_exception_read_failure_retries_and_continues(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
        self.api.fail_file_reads(".security/break-glass.json", HEAD, times=1)
        result = self.run_watch(inputs)
        self.assertEqual(result["action"], "chain")
        self.assertEqual(result["next_chunk"], 2)
        self.assertEqual(self.clock.sleeps, [2, 19800])
        self.assertEqual(self.api.statuses, [])
        self.assertEqual(self.api.workflow_dispatches, [])

    def test_persistent_exception_read_failure_fails_closed_on_exact_sha(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
        self.api.fail_file_reads(".security/break-glass.json", HEAD, times=100)
        result = self.run_watch(inputs)
        self.assertEqual(result["action"], "publish_failure")
        self.assertEqual(result["reason"], "verification_failed")
        self.assertEqual(result["sleep_seconds"], 0)
        self.assertEqual(self.clock.sleeps, [2, 2])
        self.assertEqual(self.api.statuses, [])
        published = self.run_publish(inputs, reason="verification_failed")
        self.assertEqual(published["action"], "published")
        self.assertEqual(published["state"], "failure")
        self.assertIn("verification failed", published["description"])
        self.assertEqual(self.api.statuses[-1]["sha"], HEAD)
        self.assertEqual(self.api.statuses[-1]["state"], "failure")

    def test_exception_changed_on_same_head_fails_closed_after_sleep(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)

        def sleep_and_change_exception(seconds):
            self.clock.sleeps.append(seconds)
            self.clock.now = self.clock.now + timedelta(seconds=float(seconds))
            changed = json.loads(self.api.files[(".security/break-glass.json", HEAD)].decode("utf-8"))
            changed["reason"] = "Changed during wait"
            self.api.files[(".security/break-glass.json", HEAD)] = json.dumps(changed, sort_keys=True).encode("utf-8")

        result = self.run_watch(inputs, sleep_fn=sleep_and_change_exception)
        self.assertEqual(result["action"], "publish_failure")
        self.assertEqual(result["reason"], "verification_failed")
        self.assertEqual(result["sleep_seconds"], 19800)
        self.assertEqual(self.clock.sleeps, [19800, 2, 2])
        self.assertEqual(self.api.statuses, [])

    def test_temporary_unverifiable_reviews_retries_and_continues(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
        self.api.fail_times("GET", "/reviews", 1)
        result = self.run_watch(inputs)
        self.assertEqual(result["action"], "chain")
        self.assertEqual(result["next_chunk"], 2)
        self.assertEqual(self.clock.sleeps, [2, 19800])
        self.assertEqual(self.api.statuses, [])

    def test_persistent_unverifiable_issue_fails_closed(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
        self.api.fail("GET", "/issues/500")
        result = self.run_watch(inputs)
        self.assertEqual(result["action"], "publish_failure")
        self.assertIn("unverifiable", result["reason"])
        self.assertEqual(result["sleep_seconds"], 0)
        self.assertEqual(self.clock.sleeps, [2, 2])
        self.assertEqual(self.api.statuses, [])
        published = self.run_publish(inputs, reason=result["reason"])
        self.assertEqual(published["action"], "published")
        self.assertEqual(published["state"], "failure")
        self.assertIn("unverifiable", published["description"])
        self.assertEqual(self.api.statuses[-1]["sha"], HEAD)

    def test_active_lower_id_duplicate_watcher_returns_duplicate_immediately(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
        self.api.add_watchdog_run(
            inputs["pr_number"], inputs["head_sha"], inputs["watchdog_key"], inputs["chunk"],
            run_id=500, status="in_progress", conclusion=None,
        )
        result = self.run_watch(inputs, current_run_id=900)
        self.assertEqual(result["action"], "duplicate")
        self.assertEqual(result["reason"], "duplicate")
        self.assertEqual(result["sleep_seconds"], 0)
        self.assertEqual(self.clock.sleeps, [])
        self.assertEqual(self.api.statuses, [])
        self.assertEqual(self.api.workflow_dispatches, [])

    def test_completed_success_lower_id_duplicate_watcher_returns_duplicate(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
        self.api.add_watchdog_run(
            inputs["pr_number"], inputs["head_sha"], inputs["watchdog_key"], inputs["chunk"],
            run_id=500, status="completed", conclusion="success",
        )
        result = self.run_watch(inputs, current_run_id=900)
        self.assertEqual(result["action"], "duplicate")
        self.assertEqual(result["sleep_seconds"], 0)
        self.assertEqual(self.clock.sleeps, [])
        self.assertEqual(self.api.statuses, [])
        self.assertEqual(self.api.workflow_dispatches, [])

    def test_failed_lower_id_run_does_not_block_recovery_watcher(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
        self.api.add_watchdog_run(
            inputs["pr_number"], inputs["head_sha"], inputs["watchdog_key"], inputs["chunk"],
            run_id=500, status="completed", conclusion="failure",
        )
        result = self.run_watch(inputs, current_run_id=900)
        self.assertEqual(result["action"], "chain")
        self.assertEqual(result["next_chunk"], 2)
        self.assertEqual(self.clock.sleeps, [19800])

    def test_active_same_id_run_is_not_treated_as_duplicate(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
        self.api.add_watchdog_run(
            inputs["pr_number"], inputs["head_sha"], inputs["watchdog_key"], inputs["chunk"],
            run_id=900, status="in_progress", conclusion=None,
        )
        result = self.run_watch(inputs, current_run_id=900)
        self.assertEqual(result["action"], "chain")
        self.assertEqual(result["next_chunk"], 2)

    def test_duplicate_query_error_is_not_confirmation_and_fails_closed(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
        self.api.fail("GET", "break-glass-watchdog.yml/runs")
        result = self.run_watch(inputs, current_run_id=900)
        self.assertEqual(result["action"], "publish_failure")
        self.assertEqual(result["reason"], "duplicate_check_failed")
        self.assertEqual(result["sleep_seconds"], 0)
        self.assertEqual(self.clock.sleeps, [2, 2])
        self.assertEqual(self.api.statuses, [])
        published = self.run_publish(inputs, reason="duplicate_check_failed")
        self.assertEqual(published["action"], "published")
        self.assertEqual(published["state"], "failure")
        self.assertEqual(self.api.statuses[-1]["sha"], HEAD)
        self.assertIn("verification failed", self.api.statuses[-1]["description"])

    def test_temporary_duplicate_query_error_retries_then_continues(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
        self.api.fail_times("GET", "break-glass-watchdog.yml/runs", 1)
        result = self.run_watch(inputs, current_run_id=900)
        self.assertEqual(result["action"], "chain")
        self.assertEqual(result["next_chunk"], 2)
        self.assertEqual(self.clock.sleeps, [2, 19800])

    def test_temporary_policy_evaluation_failure_retries_and_continues(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
        self.api.fail_times("GET", "/jobs", 1)
        result = self.run_watch(inputs)
        self.assertEqual(result["action"], "chain")
        self.assertEqual(result["next_chunk"], 2)
        self.assertEqual(self.clock.sleeps, [2, 19800])
        self.assertEqual(self.api.statuses, [])

    def test_persistent_policy_evaluation_failure_fails_closed(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
        self.api.fail("GET", "/jobs")
        result = self.run_watch(inputs)
        self.assertEqual(result["action"], "publish_failure")
        self.assertEqual(result["sleep_seconds"], 0)
        self.assertIn("policy evaluation failed", result["reason"])
        self.assertEqual(self.clock.sleeps, [2, 2])
        self.assertEqual(self.api.statuses, [])
        published = self.run_publish(inputs, reason=result["reason"])
        self.assertEqual(published["action"], "published")
        self.assertEqual(published["state"], "failure")
        self.assertEqual(self.api.statuses[-1]["sha"], HEAD)
        self.assertEqual(self.api.statuses[-1]["state"], "failure")

    def test_missing_scan_run_requests_failure_without_sleep_or_chain(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
        self.api.runs.clear()
        result = self.run_watch(inputs)
        self.assertEqual(result["action"], "publish_failure")
        self.assertIn("missing Security Scan run for head", result["reason"])
        self.assertEqual(result["sleep_seconds"], 0)
        self.assertEqual(self.clock.sleeps, [])
        self.assertEqual(self.api.statuses, [])
        self.assertEqual(self.api.workflow_dispatches, [])

    def test_initial_failure_does_not_sleep_or_chain(self):
        _exception, inputs = self.seed(expires_in_seconds=600)
        self.clock.now = self.clock.now + timedelta(seconds=601)
        result = self.run_watch(inputs)
        self.assertEqual(result["action"], "publish_failure")
        self.assertIn("break-glass exception expired", result["reason"])
        self.assertEqual(result["sleep_seconds"], 0)
        self.assertEqual(self.clock.sleeps, [])
        self.assertEqual(self.api.statuses, [])
        self.assertEqual(self.api.workflow_dispatches, [])


class WatchdogDispatchandFinalizeTests(WatchdogTestCase):
    def test_chain_dispatch_http_error_is_unconfirmed(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600, chunk=2)
        self.api.dispatch_fail_keys.add(inputs["watchdog_key"])
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            rc = break_glass_watchdog.main(
                ["--mode", "dispatch", "--security-dir", str(SECURITY_DIR)],
                client=self.api,
                now_fn=self.clock.now_fn,
                sleep_fn=lambda _s: None,
                env=self.env_for(inputs),
            )
        self.assertEqual(rc, 1)
        result = json.loads(stdout.getvalue())
        self.assertEqual(result["action"], "dispatch_failed")
        self.assertFalse(result["confirmed"])
        self.assertIn("dispatch_failed", result["error"])
        self.assertEqual(self.api.workflow_dispatches, [])
        self.assertEqual(self.api.statuses, [])

    def test_chain_dispatch_204_without_visible_run_is_unconfirmed(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600, chunk=2)
        self.api.dispatch_creates_run = False
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            rc = break_glass_watchdog.main(
                ["--mode", "dispatch", "--security-dir", str(SECURITY_DIR)],
                client=self.api,
                now_fn=self.clock.now_fn,
                sleep_fn=lambda _s: None,
                env=self.env_for(inputs),
            )
        self.assertEqual(rc, 1)
        result = json.loads(stdout.getvalue())
        self.assertEqual(result["action"], "dispatch_failed")
        self.assertFalse(result["confirmed"])
        self.assertIn("watchdog_run_not_visible", result["error"])
        self.assertEqual(len(self.api.workflow_dispatches), 1)
        self.assertEqual(self.api.watchdog_runs, [])
        self.assertEqual(self.api.statuses, [])

    def test_finalize_publishes_failure_for_watch_failure_cancel_and_timeout_and_is_idempotent(self):
        for watch_result in ("failure", "cancelled", "timed_out"):
            with self.subTest(result=watch_result):
                self.api = FakeGitHubAPI(self.policy)
                self.clock = FakeClock(self.start_now)
                _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
                self.seed_success_status()
                first = self.run_finalize(
                    inputs,
                    watch_result=watch_result,
                    publish_result="skipped",
                    chain_result="skipped",
                    watch_action="",
                    watch_reason="",
                )
                self.assertEqual(first["action"], "published")
                self.assertEqual(first["state"], "failure")
                self.assertIn("watchdog", first["description"])
                self.assertEqual(len(self.api.statuses), 2)
                self.assertEqual(self.api.statuses[-1]["state"], "failure")
                self.assertEqual(self.api.statuses[-1]["sha"], HEAD)
                second = self.run_finalize(
                    inputs,
                    watch_result=watch_result,
                    publish_result="skipped",
                    chain_result="skipped",
                    watch_action="",
                    watch_reason="",
                )
                self.assertEqual(second["action"], "skipped")
                self.assertEqual(second["outcome"], "unchanged_skipped")
                self.assertEqual(len(self.api.statuses), 2)
                self.assertEqual(self.api.statuses[-1]["state"], "failure")

    def test_finalize_chain_dispatch_failure_publishes_failure(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
        result = self.run_finalize(
            inputs,
            watch_result="success",
            publish_result="skipped",
            chain_result="failure",
            watch_action="chain",
            watch_reason="still_valid",
        )
        self.assertEqual(result["action"], "published")
        self.assertEqual(result["state"], "failure")
        self.assertIn("chain_dispatch_failed", result["description"])
        self.assertEqual(self.api.statuses[-1]["sha"], HEAD)
        self.assertEqual(self.api.statuses[-1]["state"], "failure")

    def test_dispatch_distinguishes_existing_absence_and_lookup_error(self):
        with self.subTest("existing_reused"):
            self.api = FakeGitHubAPI(self.policy)
            self.clock = FakeClock(self.start_now)
            _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
            descriptor = {k: inputs[k] for k in ("pr_number", "head_sha", "expires_at", "watchdog_key", "chunk")}
            self.api.add_watchdog_run(
                inputs["pr_number"], inputs["head_sha"], inputs["watchdog_key"], 2,
                status="queued", conclusion=None, run_id=800,
            )
            result = publish_policy.dispatch_and_confirm_watchdog(
                self.api, self.policy, descriptor, sleep_fn=lambda _s: None
            )
            self.assertTrue(result["confirmed"])
            self.assertTrue(result["existing"])
            self.assertEqual(result["run_id"], 800)
            self.assertEqual(self.api.workflow_dispatches, [])
            self.assertEqual(len(self.api.watchdog_runs), 1)
        with self.subTest("confirmed_absence_dispatches"):
            self.api = FakeGitHubAPI(self.policy)
            self.clock = FakeClock(self.start_now)
            _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
            descriptor = {k: inputs[k] for k in ("pr_number", "head_sha", "expires_at", "watchdog_key", "chunk")}
            result = publish_policy.dispatch_and_confirm_watchdog(
                self.api, self.policy, descriptor, sleep_fn=lambda _s: None
            )
            self.assertTrue(result["confirmed"])
            self.assertFalse(result["existing"])
            self.assertEqual(len(self.api.workflow_dispatches), 1)
            self.assertEqual(len(self.api.watchdog_runs), 1)
            inputs_sent = self.api.workflow_dispatches[0]["inputs"]
            self.assertEqual(inputs_sent["pr_number"], "17")
            self.assertEqual(inputs_sent["head_sha"], HEAD)
            self.assertEqual(inputs_sent["watchdog_key"], inputs["watchdog_key"])
            self.assertEqual(inputs_sent["chunk"], "1")
        with self.subTest("lookup_error_blocks_dispatch"):
            self.api = FakeGitHubAPI(self.policy)
            self.clock = FakeClock(self.start_now)
            _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
            descriptor = {k: inputs[k] for k in ("pr_number", "head_sha", "expires_at", "watchdog_key", "chunk")}
            self.api.fail("GET", "break-glass-watchdog.yml/runs")
            result = publish_policy.dispatch_and_confirm_watchdog(
                self.api, self.policy, descriptor, sleep_fn=lambda _s: None
            )
            self.assertFalse(result["confirmed"])
            self.assertIn("active_lookup_failed", result["error"])
            self.assertEqual(self.api.workflow_dispatches, [])
            self.assertEqual(self.api.watchdog_runs, [])
            self.assertGreaterEqual(
                sum(1 for method, path in self.api.calls if method == "GET" and "break-glass-watchdog.yml/runs" in path),
                int(self.policy["break_glass"]["watchdog"]["verify_attempts"]),
            )

    def test_finalize_safe_states_do_not_write(self):
        cases = [
            ("success", "skipped", "success", "chain", "still_valid"),
            ("success", "skipped", "skipped", "duplicate", "duplicate"),
            ("success", "skipped", "skipped", "stop", "head_moved"),
            ("success", "skipped", "skipped", "stop", "pr_not_open"),
        ]
        for watch_result, publish_result, chain_result, watch_action, watch_reason in cases:
            with self.subTest(action=watch_action, reason=watch_reason):
                self.api = FakeGitHubAPI(self.policy)
                self.clock = FakeClock(self.start_now)
                _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
                result = self.run_finalize(
                    inputs,
                    watch_result=watch_result,
                    publish_result=publish_result,
                    chain_result=chain_result,
                    watch_action=watch_action,
                    watch_reason=watch_reason,
                )
                self.assertEqual(result["action"], "skipped")
                self.assertEqual(result["reason"], "safe_state")
                self.assertEqual(self.api.statuses, [])

    def test_finalize_moved_head_or_closed_pr_never_writes_old_sha(self):
        for subcase in ("head_moved", "closed"):
            with self.subTest(case=subcase):
                self.api = FakeGitHubAPI(self.policy)
                self.clock = FakeClock(self.start_now)
                _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
                if subcase == "head_moved":
                    self.api.pulls[17]["head"]["sha"] = MOVED_HEAD
                else:
                    self.api.pulls[17]["state"] = "closed"
                result = self.run_finalize(
                    inputs,
                    watch_result="failure",
                    publish_result="skipped",
                    chain_result="skipped",
                    watch_action="",
                    watch_reason="",
                )
                self.assertEqual(result["action"], "skipped")
                self.assertEqual(result["reason"], "pr_not_open" if subcase == "closed" else "head_moved")
                self.assertEqual(self.api.statuses, [])


class WatchdogPublishTests(WatchdogTestCase):
    def test_publish_mode_with_moved_head_publishes_nothing(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
        self.api.pulls[17]["head"]["sha"] = MOVED_HEAD
        result = self.run_publish(inputs, reason="chain_limit")
        self.assertEqual(result["action"], "skipped")
        self.assertEqual(result["reason"], "head_moved")
        self.assertEqual(self.api.statuses, [])

    def test_publish_mode_closed_pr_publishes_nothing(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
        self.api.pulls[17]["state"] = "closed"
        result = self.run_publish(inputs, reason="chain_limit")
        self.assertEqual(result["action"], "skipped")
        self.assertEqual(result["reason"], "pr_not_open")
        self.assertEqual(self.api.statuses, [])

    def test_publish_mode_never_publishes_success(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
        result = self.run_publish(inputs)
        self.assertEqual(result["action"], "skipped")
        self.assertEqual(result["reason"], "not_failure")
        self.assertEqual(self.api.statuses, [])

    def test_publish_mode_missing_scan_run_publishes_failure(self):
        _exception, inputs = self.seed(expires_in_seconds=600)
        self.clock.now = self.clock.now + timedelta(seconds=601)
        self.api.runs.clear()
        result = self.run_publish(inputs)
        self.assertEqual(result["action"], "published")
        self.assertEqual(result["state"], "failure")
        self.assertIn("missing Security Scan run for head", result["description"])
        self.assertEqual(len(self.api.statuses), 1)
        self.assertEqual(self.api.statuses[-1]["state"], "failure")
        self.assertEqual(self.api.statuses[-1]["sha"], HEAD)

    def test_main_watch_writes_output_path_and_github_output(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
        env = self.env_for(inputs)
        with tempfile.TemporaryDirectory() as tmp:
            output_path = Path(tmp) / "watchdog-result.json"
            github_output = Path(tmp) / "github-output.txt"
            env["GITHUB_OUTPUT"] = str(github_output)
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = break_glass_watchdog.main(
                    [
                        "--mode",
                        "watch",
                        "--security-dir",
                        str(SECURITY_DIR),
                        "--output-path",
                        str(output_path),
                    ],
                    client=self.api,
                    now_fn=self.clock.now_fn,
                    sleep_fn=self.clock.sleep_fn,
                    env=env,
                )
            self.assertEqual(rc, 0)
            result = json.loads(output_path.read_text(encoding="utf-8"))
            self.assertEqual(result["action"], "chain")
            self.assertEqual(result["next_chunk"], 2)
            printed = json.loads(stdout.getvalue())
            self.assertEqual(printed["action"], "chain")
            lines = dict(
                line.split("=", 1)
                for line in github_output.read_text(encoding="utf-8").splitlines()
            )
            self.assertEqual(lines["action"], "chain")
            self.assertEqual(lines["chunk"], "1")
            self.assertEqual(lines["next_chunk"], "2")
            self.assertEqual(lines["watchdog_key"], inputs["watchdog_key"])
            self.assertEqual(lines["pr_number"], "17")


class WatchdogSupervisorTests(WatchdogTestCase):
    def test_supervisor_publishes_failure_for_failure_cancelled_timed_out_and_repeat_is_idempotent(self):
        for conclusion in ("failure", "cancelled", "timed_out"):
            with self.subTest(conclusion=conclusion):
                self.api = FakeGitHubAPI(self.policy)
                self.clock = FakeClock(self.start_now)
                _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
                self.seed_success_status()
                run = self.api.add_watchdog_run(
                    inputs["pr_number"],
                    inputs["head_sha"],
                    inputs["watchdog_key"],
                    inputs["chunk"],
                    status="completed",
                    conclusion=conclusion,
                )
                first = self.run_supervise(run["id"])
                self.assertEqual(first["action"], "published")
                self.assertEqual(first["state"], "failure")
                self.assertIn(conclusion, first["description"])
                self.assertEqual(len(self.api.statuses), 2)
                self.assertEqual(self.api.statuses[-1]["state"], "failure")
                self.assertEqual(self.api.statuses[-1]["sha"], HEAD)
                second = self.run_supervise(run["id"])
                self.assertEqual(second["action"], "skipped")
                self.assertEqual(second["outcome"], "unchanged_skipped")
                self.assertEqual(len(self.api.statuses), 2)
                self.assertEqual(self.api.statuses[-1]["state"], "failure")
                self.assertFalse(any(s["state"] == "success" for s in self.api.statuses[-1:]))

    def test_supervisor_never_writes_on_head_moved_or_closed_pr(self):
        for subcase in ("head_moved", "closed"):
            with self.subTest(case=subcase):
                self.api = FakeGitHubAPI(self.policy)
                self.clock = FakeClock(self.start_now)
                _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
                self.seed_success_status()
                run = self.api.add_watchdog_run(
                    inputs["pr_number"],
                    inputs["head_sha"],
                    inputs["watchdog_key"],
                    inputs["chunk"],
                    status="completed",
                    conclusion="failure",
                )
                if subcase == "head_moved":
                    self.api.pulls[17]["head"]["sha"] = MOVED_HEAD
                else:
                    self.api.pulls[17]["state"] = "closed"
                result = self.run_supervise(run["id"])
                self.assertEqual(result["action"], "skipped")
                self.assertEqual(result["reason"], "head_moved" if subcase == "head_moved" else "pr_not_open")
                self.assertEqual(len(self.api.statuses), 1)
                self.assertEqual(self.api.statuses[0]["state"], "success")

    def test_supervisor_verifies_correlation_against_api_not_only_title(self):
        with self.subTest("wrong_key"):
            self.api = FakeGitHubAPI(self.policy)
            self.clock = FakeClock(self.start_now)
            _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
            run = self.api.add_watchdog_run(
                17, HEAD, "f" * 32, inputs["chunk"], status="completed", conclusion="failure"
            )
            result = self.run_supervise(run["id"])
            self.assertEqual(result["action"], "skipped")
            self.assertEqual(result["reason"], "correlation_mismatch")
            self.assertEqual(self.api.statuses, [])
        with self.subTest("wrong_workflow_name"):
            self.api = FakeGitHubAPI(self.policy)
            self.clock = FakeClock(self.start_now)
            _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
            run = self.api.add_watchdog_run(
                17, HEAD, inputs["watchdog_key"], inputs["chunk"],
                status="completed", conclusion="failure", name="Other Workflow",
            )
            result = self.run_supervise(run["id"])
            self.assertEqual(result["action"], "skipped")
            self.assertEqual(result["reason"], "unverified_run")
            self.assertEqual(self.api.statuses, [])
        with self.subTest("wrong_path"):
            self.api = FakeGitHubAPI(self.policy)
            self.clock = FakeClock(self.start_now)
            _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
            run = self.api.add_watchdog_run(
                17, HEAD, inputs["watchdog_key"], inputs["chunk"],
                status="completed", conclusion="failure", path=".github/workflows/other.yml",
            )
            result = self.run_supervise(run["id"])
            self.assertEqual(result["action"], "skipped")
            self.assertEqual(result["reason"], "unverified_run")
            self.assertEqual(self.api.statuses, [])
        with self.subTest("success_conclusion"):
            self.api = FakeGitHubAPI(self.policy)
            self.clock = FakeClock(self.start_now)
            _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
            run = self.api.add_watchdog_run(
                17, HEAD, inputs["watchdog_key"], inputs["chunk"],
                status="completed", conclusion="success",
            )
            result = self.run_supervise(run["id"])
            self.assertEqual(result["action"], "skipped")
            self.assertEqual(result["reason"], "conclusion_success")
            self.assertEqual(self.api.statuses, [])

    def test_supervisor_skips_when_other_active_watcher_exists(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
        failed = self.api.add_watchdog_run(
            inputs["pr_number"], inputs["head_sha"], inputs["watchdog_key"], inputs["chunk"],
            status="completed", conclusion="failure", run_id=700,
        )
        self.api.add_watchdog_run(
            inputs["pr_number"], inputs["head_sha"], inputs["watchdog_key"], 2,
            status="queued", conclusion=None, run_id=701,
        )
        result = self.run_supervise(failed["id"])
        self.assertEqual(result["action"], "skipped")
        self.assertEqual(result["reason"], "active_watcher_exists")
        self.assertEqual(self.api.statuses, [])

    def test_supervisor_unreadable_run_and_pr_fail_visible(self):
        with self.subTest("run_unreadable"):
            self.api = FakeGitHubAPI(self.policy)
            self.clock = FakeClock(self.start_now)
            self.api.fail("GET", "/actions/runs/777")
            result = self.run_supervise(777)
            self.assertEqual(result["action"], "error")
            self.assertEqual(result["reason"], "run_unreadable")
            self.assertEqual(self.api.statuses, [])
            with tempfile.TemporaryDirectory() as tmp:
                event_path = Path(tmp) / "event.json"
                event_path.write_text(json.dumps({"workflow_run": {"id": 777}}), encoding="utf-8")
                env = {"GITHUB_EVENT_PATH": str(event_path), "EVENT_NAME": "workflow_run"}
                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    rc = break_glass_watchdog.main(
                        ["--mode", "supervise", "--security-dir", str(SECURITY_DIR)],
                        client=self.api,
                        now_fn=self.clock.now_fn,
                        sleep_fn=lambda _s: None,
                        env=env,
                    )
                self.assertEqual(rc, 1)
                payload = json.loads(stdout.getvalue())
                self.assertEqual(payload["action"], "error")
                self.assertEqual(payload["reason"], "run_unreadable")
        with self.subTest("pr_unreadable"):
            self.api = FakeGitHubAPI(self.policy)
            self.clock = FakeClock(self.start_now)
            _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
            run = self.api.add_watchdog_run(
                inputs["pr_number"], inputs["head_sha"], inputs["watchdog_key"], inputs["chunk"],
                status="completed", conclusion="failure", run_id=778,
            )
            self.api.fail("GET", "/pulls/17")
            result = self.run_supervise(run["id"])
            self.assertEqual(result["action"], "error")
            self.assertEqual(result["reason"], "pr_unreadable")
            self.assertEqual(self.api.statuses, [])
            with tempfile.TemporaryDirectory() as tmp:
                event_path = Path(tmp) / "event.json"
                event_path.write_text(json.dumps({"workflow_run": {"id": 778}}), encoding="utf-8")
                env = {"GITHUB_EVENT_PATH": str(event_path), "EVENT_NAME": "workflow_run"}
                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    rc = break_glass_watchdog.main(
                        ["--mode", "supervise", "--security-dir", str(SECURITY_DIR)],
                        client=self.api,
                        now_fn=self.clock.now_fn,
                        sleep_fn=lambda _s: None,
                        env=env,
                    )
                self.assertEqual(rc, 1)
                payload = json.loads(stdout.getvalue())
                self.assertEqual(payload["action"], "error")
                self.assertEqual(payload["reason"], "pr_unreadable")

    def test_supervisor_exception_read_failures(self):
        with self.subTest("temporary"):
            self.api = FakeGitHubAPI(self.policy)
            self.clock = FakeClock(self.start_now)
            _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
            run = self.api.add_watchdog_run(
                inputs["pr_number"], inputs["head_sha"], inputs["watchdog_key"], inputs["chunk"],
                status="completed", conclusion="failure",
            )
            self.api.fail_file_reads(".security/break-glass.json", HEAD, times=1)
            result = self.run_supervise(run["id"])
            self.assertEqual(result["action"], "published")
            self.assertEqual(result["state"], "failure")
            self.assertEqual(self.api.statuses[-1]["sha"], HEAD)
            self.assertEqual(self.clock.sleeps, [2])
        with self.subTest("persistent"):
            self.api = FakeGitHubAPI(self.policy)
            self.clock = FakeClock(self.start_now)
            _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
            run = self.api.add_watchdog_run(
                inputs["pr_number"], inputs["head_sha"], inputs["watchdog_key"], inputs["chunk"],
                status="completed", conclusion="timed_out",
            )
            self.api.fail_file_reads(".security/break-glass.json", HEAD, times=100)
            result = self.run_supervise(run["id"])
            self.assertEqual(result["action"], "published")
            self.assertEqual(result["state"], "failure")
            self.assertIn("verification failed", result["description"])
            self.assertEqual(self.api.statuses[-1]["sha"], HEAD)
            self.assertEqual(self.api.statuses[-1]["state"], "failure")
            self.assertEqual(self.clock.sleeps, [2, 2])


if __name__ == "__main__":
    unittest.main()
