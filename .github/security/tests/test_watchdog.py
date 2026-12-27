#!/usr/bin/env python3
"""Unit tests for the break-glass expiry watchdog."""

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
        self.api.register_scan_run(1000, sha, event="pull_request", high_findings=[HIGH_FINDING])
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

    def run_watch(self, inputs, *, current_run_id=None, sleep_fn=None):
        return break_glass_watchdog.run_watch(
            self.api,
            self.policy,
            inputs,
            now_fn=self.clock.now_fn,
            sleep_fn=sleep_fn or self.clock.sleep_fn,
            current_run_id=current_run_id,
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
        self.assertEqual(
            publish_policy.watchdog_run_title(key, 2),
            f"Break-glass watchdog {key} chunk 2",
        )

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
                    sleep_fn=self.clock.sleep_fn,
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

        self.api.statuses.append(
            {
                "id": 1,
                "sha": HEAD,
                "context": "security-policy",
                "state": "success",
                "description": "security gate passed via break-glass until previous",
                "target_url": "https://example.invalid/previous",
                "created_at": self.iso(self.start_now - timedelta(hours=1)),
            }
        )
        published = break_glass_watchdog.run_publish(
            self.api, self.policy, inputs, now_fn=self.clock.now_fn
        )
        self.assertEqual(published["action"], "published")
        self.assertEqual(published["outcome"], "published")
        self.assertEqual(published["state"], "failure")
        self.assertIn("break-glass exception expired", published["description"])
        self.assertEqual(len(self.api.statuses), 2)
        self.assertEqual(self.api.statuses[-1]["state"], "failure")
        self.assertIn("break-glass exception expired", self.api.statuses[-1]["description"])
        self.assertEqual(self.api.workflow_dispatches, [])

    def test_long_expiry_chains_next_chunk_after_330_minutes(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
        result = self.run_watch(inputs)
        self.assertEqual(result["action"], "chain")
        self.assertEqual(result["next_chunk"], 2)
        self.assertEqual(result["sleep_seconds"], 19800)
        self.assertEqual(self.clock.sleeps, [19800])
        self.assertEqual(self.api.statuses, [])
        self.assertEqual(self.api.workflow_dispatches, [])
        self.assertEqual(self.api.watchdog_runs, [])

    def test_chunk_at_limit_stops_without_chain_when_still_valid(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600, chunk=5)
        result = self.run_watch(inputs)
        self.assertEqual(result["action"], "stop")
        self.assertEqual(result["reason"], "chain_limit")
        self.assertEqual(result["sleep_seconds"], 19800)
        self.assertNotIn("next_chunk", result)
        self.assertEqual(self.clock.sleeps, [19800])
        self.assertEqual(self.api.statuses, [])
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

    def test_exception_changed_during_sleep_stops_without_publish_or_chain(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)

        def sleep_and_change_exception(seconds):
            self.clock.sleeps.append(seconds)
            self.clock.now = self.clock.now + timedelta(seconds=float(seconds))
            changed = json.loads(self.api.files[(".security/break-glass.json", HEAD)].decode("utf-8"))
            changed["reason"] = "Changed during wait"
            self.api.files[(".security/break-glass.json", HEAD)] = json.dumps(changed, sort_keys=True).encode("utf-8")

        result = self.run_watch(inputs, sleep_fn=sleep_and_change_exception)
        self.assertEqual(result["action"], "stop")
        self.assertEqual(result["reason"], "exception_changed")
        self.assertEqual(result["sleep_seconds"], 19800)
        self.assertEqual(self.api.statuses, [])
        self.assertEqual(self.api.workflow_dispatches, [])

    def test_active_lower_id_duplicate_watcher_returns_duplicate_immediately(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
        self.api.watchdog_runs.append(
            {
                "id": 500,
                "event": "workflow_dispatch",
                "status": "in_progress",
                "display_title": publish_policy.watchdog_run_title(inputs["watchdog_key"], inputs["chunk"]),
            }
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
        self.api.watchdog_runs.append(
            {
                "id": 500,
                "event": "workflow_dispatch",
                "status": "completed",
                "conclusion": "success",
                "display_title": publish_policy.watchdog_run_title(inputs["watchdog_key"], inputs["chunk"]),
            }
        )
        result = self.run_watch(inputs, current_run_id=900)
        self.assertEqual(result["action"], "duplicate")
        self.assertEqual(result["sleep_seconds"], 0)
        self.assertEqual(self.clock.sleeps, [])
        self.assertEqual(self.api.statuses, [])
        self.assertEqual(self.api.workflow_dispatches, [])

    def test_failed_lower_id_run_does_not_block_recovery_watcher(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
        self.api.watchdog_runs.append(
            {
                "id": 500,
                "event": "workflow_dispatch",
                "status": "completed",
                "conclusion": "failure",
                "display_title": publish_policy.watchdog_run_title(inputs["watchdog_key"], inputs["chunk"]),
            }
        )
        result = self.run_watch(inputs, current_run_id=900)
        self.assertEqual(result["action"], "chain")
        self.assertEqual(result["next_chunk"], 2)
        self.assertEqual(self.clock.sleeps, [19800])

    def test_active_same_id_run_is_not_treated_as_duplicate(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
        self.api.watchdog_runs.append(
            {
                "id": 900,
                "event": "workflow_dispatch",
                "status": "in_progress",
                "display_title": publish_policy.watchdog_run_title(inputs["watchdog_key"], inputs["chunk"]),
            }
        )
        result = self.run_watch(inputs, current_run_id=900)
        self.assertEqual(result["action"], "chain")
        self.assertEqual(result["next_chunk"], 2)

    def test_missing_scan_run_requests_failure_without_sleep_or_chain(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
        self.api.runs.clear()
        result = self.run_watch(inputs)
        self.assertEqual(result["action"], "publish_failure")
        self.assertEqual(result["reason"], "missing_scan_run")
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


class WatchdogPublishTests(WatchdogTestCase):
    def test_publish_mode_with_moved_head_publishes_nothing(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
        self.api.pulls[17]["head"]["sha"] = MOVED_HEAD
        result = break_glass_watchdog.run_publish(
            self.api, self.policy, inputs, now_fn=self.clock.now_fn
        )
        self.assertEqual(result["action"], "skipped")
        self.assertEqual(result["reason"], "head_moved")
        self.assertEqual(self.api.statuses, [])
        self.assertEqual(self.api.workflow_dispatches, [])

    def test_publish_mode_missing_scan_run_publishes_failure(self):
        _exception, inputs = self.seed(expires_in_seconds=600)
        self.clock.now = self.clock.now + timedelta(seconds=601)
        self.api.runs.clear()
        result = break_glass_watchdog.run_publish(
            self.api, self.policy, inputs, now_fn=self.clock.now_fn
        )
        self.assertEqual(result["action"], "published")
        self.assertEqual(result["state"], "failure")
        self.assertIn("missing Security Scan run for head", result["description"])
        self.assertEqual(len(self.api.statuses), 1)
        self.assertEqual(self.api.statuses[-1]["state"], "failure")

    def test_publish_mode_never_publishes_success(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
        result = break_glass_watchdog.run_publish(
            self.api, self.policy, inputs, now_fn=self.clock.now_fn
        )
        self.assertEqual(result["action"], "skipped")
        self.assertEqual(result["reason"], "not_failure")
        self.assertEqual(self.api.statuses, [])
        self.assertEqual(self.api.workflow_dispatches, [])

    def test_main_watch_writes_output_path_and_github_output(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
        env = {
            "WATCHDOG_PR_NUMBER": "17",
            "WATCHDOG_HEAD_SHA": HEAD,
            "WATCHDOG_EXPIRES_AT": inputs["expires_at"],
            "WATCHDOG_KEY": inputs["watchdog_key"],
            "WATCHDOG_CHUNK": "1",
        }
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


if __name__ == "__main__":
    unittest.main()
