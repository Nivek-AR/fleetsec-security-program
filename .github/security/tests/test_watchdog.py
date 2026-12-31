#!/usr/bin/env python3
"""Deterministic tests for break-glass watchdog, closeout, dispatch and supervisor."""

from __future__ import annotations

import contextlib
import copy
import email.utils
import io
import json
import math
import os
import sys
import tempfile
import unittest
import urllib.error
from datetime import timedelta
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlparse

SECURITY_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SECURITY_DIR))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import break_glass_watchdog  # noqa: E402
import common  # noqa: E402
import publish_policy  # noqa: E402
from publisher_main_support import (  # noqa: E402
    WATCHDOG_WORKFLOW_ID,
    FakeClock,
    FakeGitHubAPI,
    install_queued_to_in_progress_omission,
)

HEAD = "a" * 40
MOVED_HEAD = "b" * 40
HIGH_FINDING = {
    "id": "zap:40018:GET:/api/v1/vehicles",
    "rule": "40018:High finding",
    "path": "GET /api/v1/vehicles",
    "message": "high finding",
}
REPO = "Nivek-AR/fleetsec-security-program"
BG5_PR = 34
BG5_SHA = "5588d21bc0c3c74065687d1b4da1b0a71b591331"
BG5_RUN_HEAD_SHA = "daf827370ffa7d91317fdd7b4ea57c4c3e7066eb"
BG5_RUN_ID = 52151666408
BG5_KEY = "711061921d41022d7f95900ddd975adf"
BG5_TITLE = f"Break-glass watchdog pr={BG5_PR} sha={BG5_SHA} key={BG5_KEY} chunk=1"
BG5_FINDING_ID = "image-pin:unpinned-image-or-action:tmp-bg5/Dockerfile:1"
BG5_FIXTURE_PATH = SECURITY_DIR / "fixtures" / "watchdog_run_52151666408.json"
BG5_EXCEPTION = {
    "schema": "fleetsec.break-glass.v1",
    "pull_request": 34,
    "created_at": "2026-12-27T18:15:30Z",
    "expires_at": "2026-12-28T01:00:30Z",
    "critical_issue": 35,
    "authorized_findings": ["image-pin:unpinned-image-or-action:tmp-bg5/Dockerfile:1"],
    "reason": "Phase B BG-5 real break-glass expiry and chained watchdog validation",
    "risk_acceptance": "Temporary test PR only; never merged",
}
BG5_FINDING = {
    "id": BG5_FINDING_ID,
    "rule": "unpinned-image-or-action",
    "path": "tmp-bg5/Dockerfile:1",
    "line": 1,
    "message": "unpinned image or action",
}
MISSING = object()


def load_bg5_fixture() -> dict:
    return json.loads(BG5_FIXTURE_PATH.read_text(encoding="utf-8"))


class WatchdogTestCase(unittest.TestCase):
    def setUp(self):
        self.policy = common.load_policy(SECURITY_DIR)
        self.api = FakeGitHubAPI(self.policy)
        self.start_now = common.utcnow().replace(microsecond=0)
        self.clock = FakeClock(self.start_now)

    def iso(self, value):
        return value.isoformat().replace("+00:00", "Z")

    def seed_bg5(self):
        self.clock = FakeClock(common.parse_iso("2026-12-27T19:00:00Z"))
        self.start_now = self.clock.now
        self.api = FakeGitHubAPI(self.policy)
        self.api.add_pr(BG5_PR, BG5_SHA)
        self.api.register_scan_run(
            52151591949,
            BG5_SHA,
            event="pull_request",
            high_findings=[dict(BG5_FINDING)],
        )
        exception = copy.deepcopy(BG5_EXCEPTION)
        self.api.files[(".security/break-glass.json", BG5_SHA)] = json.dumps(
            exception, sort_keys=True
        ).encode("utf-8")
        body = (
            f"<!-- fleetsec-security:critical:pr-{BG5_PR} -->\n"
            f"<!-- fleetsec-security:findings:{json.dumps([BG5_FINDING_ID])} -->\n"
            "Critical issue linked to break-glass\n"
        )
        self.api.add_issue(35, "Critical break-glass finding", body, ["security/critical"])
        submitted_at = "2026-12-27T18:20:00Z"
        for index, approver in enumerate(self.policy["break_glass"]["approvers"]):
            self.api.pr_reviews[BG5_PR].append(
                {
                    "id": 9100 + index,
                    "state": "APPROVED",
                    "commit_id": BG5_SHA,
                    "submitted_at": submitted_at,
                    "user": {"login": approver["login"], "id": approver["id"]},
                }
            )
        key = publish_policy.break_glass_watchdog_key(
            BG5_PR, BG5_SHA, exception["expires_at"], exception
        )
        self.assertEqual(key, BG5_KEY)
        inputs = {
            "pr_number": BG5_PR,
            "head_sha": BG5_SHA,
            "expires_at": exception["expires_at"],
            "watchdog_key": key,
            "chunk": 1,
        }
        return exception, inputs

    def fixture_variant(self, **changes) -> dict:
        run = copy.deepcopy(load_bg5_fixture())
        for key, value in changes.items():
            if value is MISSING:
                run.pop(key, None)
            else:
                run[key] = value
        return run

    def incomplete_run_variants(self) -> list[tuple[str, object]]:
        return [
            ("missing_workflow_id", self.fixture_variant(workflow_id=MISSING)),
            ("missing_path", self.fixture_variant(path=MISSING)),
            ("missing_display_title", self.fixture_variant(display_title=MISSING)),
            ("missing_status", self.fixture_variant(status=MISSING)),
            ("missing_id", self.fixture_variant(id=MISSING)),
            ("missing_event", self.fixture_variant(event=MISSING)),
            ("missing_repository", self.fixture_variant(repository=MISSING)),
            ("missing_repository_full_name", self.fixture_variant(repository={})),
            ("missing_head_branch", self.fixture_variant(head_branch=MISSING)),
            ("conclusion_non_string", self.fixture_variant(conclusion=1)),
            ("status_unknown", self.fixture_variant(status="skipped")),
            ("workflow_id_non_positive", self.fixture_variant(workflow_id=0)),
            ("id_non_positive", self.fixture_variant(id=0)),
            ("name_only", self.fixture_variant(display_title=MISSING, name=BG5_TITLE)),
            ("non_dict_run", "not-a-watchdog-run"),
        ]

    def foreign_run_variants(self) -> list[tuple[str, dict]]:
        title = publish_policy.watchdog_run_title
        return [
            ("wrong_workflow_id", self.fixture_variant(workflow_id=470627721)),
            ("wrong_path", self.fixture_variant(path=".github/workflows/other.yml")),
            ("wrong_event", self.fixture_variant(event="push")),
            ("wrong_head_branch", self.fixture_variant(head_branch="develop")),
            ("wrong_repository", self.fixture_variant(repository={"full_name": "other/repo"})),
            ("chunk_zero", self.fixture_variant(display_title=title(BG5_PR, BG5_SHA, BG5_KEY, 0))),
            ("chunk_too_large", self.fixture_variant(display_title=title(BG5_PR, BG5_SHA, BG5_KEY, 6))),
            ("malformed_display_title", self.fixture_variant(display_title="Break-glass watchdog run 52151666408")),
            ("title_mismatch", self.fixture_variant(display_title="Break-glass Watchdog", name=BG5_TITLE)),
        ]

    def correlation_mismatch_variants(self) -> list[tuple[str, dict]]:
        title = publish_policy.watchdog_run_title
        return [
            ("wrong_display_sha", self.fixture_variant(display_title=title(BG5_PR, "0" * 40, BG5_KEY, 1))),
            ("wrong_pr", self.fixture_variant(display_title=title(35, BG5_SHA, BG5_KEY, 1))),
            ("wrong_key", self.fixture_variant(display_title=title(BG5_PR, BG5_SHA, "f" * 32, 1))),
            ("wrong_chunk_two", self.fixture_variant(display_title=title(BG5_PR, BG5_SHA, BG5_KEY, 2))),
        ]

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

    def run_supervise(self, run_id, event=None):
        if event is None:
            run = next(
                item
                for item in self.api.watchdog_runs
                if int(item.get("id") or 0) == int(run_id)
            )
            event = {"workflow_run": copy.deepcopy(run)}
        return break_glass_watchdog.run_supervise(
            self.api,
            self.policy,
            event_name="workflow_run",
            event=event,
            now_fn=self.clock.now_fn,
            sleep_fn=self.clock.sleep_fn,
        )

    def install_queued_omission_old_active(self, inputs, *, run_id=500, chunk=None):
        old_created = self.iso(self.start_now - timedelta(days=4))
        old_active = self.api.add_watchdog_run(
            inputs["pr_number"],
            inputs["head_sha"],
            inputs["watchdog_key"],
            inputs["chunk"] if chunk is None else chunk,
            status="queued",
            conclusion=None,
            run_id=run_id,
            created_at=old_created,
        )
        transition = install_queued_to_in_progress_omission(self.api, old_active)
        return old_active, transition

    def assert_queued_omission_sequence(self, api, transition, old_id, *, expected_cycles=None):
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


class WatchdogApiBudgetTests(WatchdogTestCase):
    def test_watchdog_api_budget_uses_real_policy_and_detects_excess(self):
        budget = publish_policy.watchdog_api_budget(self.policy)
        cfg = self.policy["break_glass"]["watchdog"]
        bg = self.policy["break_glass"]
        api_limits = self.policy["api_limits"]
        transport = common.DEFAULT_REQUEST_RETRIES
        artifact_http = common.ARTIFACT_DOWNLOAD_HTTP_REQUESTS
        pages_per_query = min(
            max(1, int(cfg["inventory_max_pages"])),
            max(1, math.ceil(max(1, int(cfg["inventory_max_results"])) / 100)),
        )
        query_attempts = max(1, int(cfg["inventory_query_attempts"]))
        inventory_queries_all = 1 + len(publish_policy.ACTIVE_WATCHDOG_STATUSES)
        inventory_all_http = inventory_queries_all * pages_per_query * transport * query_attempts
        inventory_window_http = pages_per_query * transport * query_attempts
        resolve_http = transport
        verify_attempts = max(1, int(cfg["verify_attempts"]))
        confirm_attempts = max(1, int(cfg["confirm_attempts"]))
        per_poll = inventory_window_http
        snapshot_http = inventory_all_http
        per_dispatch = max(
            resolve_http
            + inventory_all_http
            + snapshot_http
            + transport
            + confirm_attempts * per_poll,
            resolve_http + verify_attempts * inventory_all_http,
            resolve_http + inventory_all_http + snapshot_http,
        )
        chain_dispatch = max(
            resolve_http
            + transport
            + inventory_all_http
            + snapshot_http
            + transport
            + confirm_attempts * per_poll,
            resolve_http + transport + verify_attempts * inventory_all_http,
        )
        reload_http = verify_attempts * 2 * transport
        jobs_pages = max(1, int(api_limits["scan_jobs_max_pages"]))
        artifacts_pages = max(1, int(api_limits["scan_artifacts_max_pages"]))
        validation_pages = max(1, int(api_limits["validation_max_pages"]))
        downloads = len(self.policy["required_jobs"]) + len(self.policy.get("extra_artifacts", []))
        approvers = len(bg["approvers"])
        eval_logical = (
            1
            + 1
            + jobs_pages
            + artifacts_pages
            + 1
            + 1
            + validation_pages
            + validation_pages
            + approvers * 2
        )
        eval_attempt_http = eval_logical * transport + downloads * artifact_http
        eval_http = verify_attempts * eval_attempt_http
        duplicate_success = resolve_http + inventory_all_http
        duplicate_error = verify_attempts * (resolve_http + inventory_all_http)
        chunk_watch_http = max(
            duplicate_success + reload_http + eval_http + reload_http + eval_http,
            duplicate_error,
        )
        publish_status_http = (1 + 20 + 1) * transport
        publish_run_http = reload_http + eval_http + publish_status_http
        plan_http = eval_attempt_http + transport
        workflow_plan_http = plan_http + (1 + 20) * transport
        chunks = max(1, int(cfg["max_chunks"]))
        chain_hours = chunks * int(cfg["max_chunk_minutes"]) / 60.0
        full_chain_http = (
            per_dispatch
            + chunks * chunk_watch_http
            + (chunks - 1) * chain_dispatch
            + 2 * publish_run_http
        )
        final_revalidation_http = reload_http + eval_http
        next_chunk_start_http = duplicate_success + reload_http + eval_http
        peak_chain_tail = final_revalidation_http + chain_dispatch + next_chunk_start_http
        publish_revalidation_http = resolve_http + inventory_all_http
        publisher_run_http = workflow_plan_http + per_dispatch + publish_revalidation_http + publish_status_http
        peak_initial = publisher_run_http + next_chunk_start_http
        max_single = max(
            per_poll,
            per_dispatch,
            chain_dispatch,
            chunk_watch_http,
            publish_run_http,
            workflow_plan_http,
        )
        hourly_limit = max(1, int(cfg["api_hourly_limit"]))
        reserve = max(0, int(cfg["api_reserve_requests"]))
        worst_peak = max(max_single, peak_chain_tail, peak_initial)
        expected = {
            "transport_attempts": transport,
            "artifact_http_requests": artifact_http,
            "inventory_queries_all": inventory_queries_all,
            "pages_per_query": pages_per_query,
            "query_attempts": query_attempts,
            "inventory_all_http": inventory_all_http,
            "inventory_window_http": inventory_window_http,
            "per_poll": per_poll,
            "per_dispatch": per_dispatch,
            "chain_dispatch": chain_dispatch,
            "per_chunk": chunk_watch_http,
            "publish_run": publish_run_http,
            "workflow_plan": workflow_plan_http,
            "final_revalidation": final_revalidation_http,
            "next_chunk_start": next_chunk_start_http,
            "peak_chain_tail": peak_chain_tail,
            "peak_initial": peak_initial,
            "worst_peak": worst_peak,
            "max_single": max_single,
            "full_chain_calls": full_chain_http,
            "chain_hours": chain_hours,
            "hourly_limit": hourly_limit,
            "reserve_requests": reserve,
            "margin_single_operation": hourly_limit - max_single,
            "available_for_other_workflows": hourly_limit - worst_peak - reserve,
        }
        for field, value in expected.items():
            self.assertEqual(budget[field], value, field)

        self.assertEqual(budget["transport_attempts"], 3)
        self.assertEqual(budget["artifact_http_requests"], 2)
        self.assertEqual(budget["inventory_queries_all"], 6)
        self.assertEqual(budget["pages_per_query"], 2)
        self.assertEqual(budget["query_attempts"], 2)
        self.assertEqual(budget["inventory_all_http"], 72)
        self.assertEqual(budget["inventory_window_http"], 12)
        self.assertEqual(budget["per_poll"], 12)
        self.assertEqual(budget["per_dispatch"], 219)
        self.assertEqual(budget["chain_dispatch"], 222)
        self.assertEqual(budget["per_chunk"], 531)
        self.assertEqual(budget["publish_run"], 294)
        self.assertEqual(budget["workflow_plan"], 136)
        self.assertEqual(budget["final_revalidation"], 228)
        self.assertEqual(budget["next_chunk_start"], 303)
        self.assertEqual(budget["peak_chain_tail"], 753)
        self.assertEqual(budget["peak_initial"], 799)
        self.assertEqual(budget["worst_peak"], 799)
        self.assertEqual(budget["max_single"], 531)
        self.assertEqual(budget["full_chain_calls"], 4350)
        self.assertAlmostEqual(budget["chain_hours"], 27.5)
        self.assertEqual(budget["hourly_limit"], 1000)
        self.assertEqual(budget["reserve_requests"], 200)
        self.assertEqual(budget["margin_single_operation"], 469)
        self.assertEqual(budget["available_for_other_workflows"], 1)
        self.assertEqual(
            budget["available_for_other_workflows"],
            budget["hourly_limit"] - budget["worst_peak"] - budget["reserve_requests"],
        )

        available = budget["hourly_limit"] - budget["reserve_requests"]
        for key in ("max_single", "peak_chain_tail", "peak_initial"):
            self.assertLessEqual(budget[key], available, key)
        self.assertEqual(available - budget["peak_initial"], 1)
        self.assertLessEqual(
            budget["full_chain_calls"],
            available * math.ceil(budget["chain_hours"]),
        )
        self.assertGreaterEqual(budget["available_for_other_workflows"], 0)

        overload_cases = (
            ("confirm_attempts", {"confirm_attempts": 20}),
            (
                "inventory_pages_results",
                {"inventory_max_pages": 3, "inventory_max_results": 400},
            ),
            ("query_attempts", {"inventory_query_attempts": 3}),
        )
        for label, changes in overload_cases:
            with self.subTest(overload=label):
                overloaded = copy.deepcopy(self.policy)
                overloaded["break_glass"]["watchdog"].update(changes)
                exceeded = publish_policy.watchdog_api_budget(overloaded)
                self.assertGreater(
                    max(
                        exceeded["max_single"],
                        exceeded["peak_chain_tail"],
                        exceeded["peak_initial"],
                    ),
                    available,
                )

    def test_available_for_other_workflows_uses_worst_peak_not_max_single(self) -> None:
        budget = publish_policy.watchdog_api_budget(self.policy)
        self.assertEqual(
            budget["worst_peak"],
            max(budget["max_single"], budget["peak_chain_tail"], budget["peak_initial"]),
        )
        self.assertEqual(budget["worst_peak"], 799)
        self.assertEqual(budget["available_for_other_workflows"], 1)
        self.assertEqual(
            budget["available_for_other_workflows"],
            budget["hourly_limit"] - budget["worst_peak"] - budget["reserve_requests"],
        )
        self.assertNotEqual(
            budget["available_for_other_workflows"],
            budget["hourly_limit"] - budget["max_single"] - budget["reserve_requests"],
        )

    def test_new_required_job_exceeds_budget_until_reviewed(self) -> None:
        budget = publish_policy.watchdog_api_budget(self.policy)
        available = budget["hourly_limit"] - budget["reserve_requests"]
        self.assertEqual(available - budget["peak_initial"], 1)
        overloaded = copy.deepcopy(self.policy)
        overloaded["required_jobs"].append(
            {
                "name": "extra-required-job",
                "artifact": "extra-required-job-report",
                "allow_break_glass": True,
                "tool": "extra",
            }
        )
        exceeded = publish_policy.watchdog_api_budget(overloaded)
        self.assertGreater(exceeded["peak_initial"], available)
        self.assertGreater(exceeded["peak_initial"], 800)


class WatchdogWatchTests(WatchdogTestCase):
    def test_expiring_soon_publishes_failure_without_chain(self):
        _exception, inputs = self.seed(expires_in_seconds=600)
        result = self.run_watch(inputs)
        self.assertEqual(result["action"], "publish_failure")
        self.assertIn("break-glass exception expired", result["reason"])
        self.assertNotIn("next_chunk", result)
        self.assertEqual(result["sleep_seconds"], 630)
        self.assertEqual(self.clock.sleeps, [630])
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

    def test_two_same_key_chunk_runs_second_does_not_chain_or_publish_success(self):
        cases = (
            ("active_first", "in_progress", None),
            ("terminal_success_first", "completed", "success"),
        )
        for label, first_status, first_conclusion in cases:
            with self.subTest(case=label):
                self.api = FakeGitHubAPI(self.policy)
                self.clock = FakeClock(self.start_now)
                _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
                self.api.add_watchdog_run(
                    inputs["pr_number"],
                    inputs["head_sha"],
                    inputs["watchdog_key"],
                    inputs["chunk"],
                    run_id=500,
                    status=first_status,
                    conclusion=first_conclusion,
                )
                self.api.add_watchdog_run(
                    inputs["pr_number"],
                    inputs["head_sha"],
                    inputs["watchdog_key"],
                    inputs["chunk"],
                    run_id=900,
                    status="in_progress",
                    conclusion=None,
                )
                result = self.run_watch(inputs, current_run_id=900)
                self.assertEqual(result["action"], "duplicate")
                self.assertEqual(result["reason"], "duplicate")
                self.assertEqual(result["sleep_seconds"], 0)
                self.assertNotIn("next_chunk", result)
                self.assertEqual(self.clock.sleeps, [])
                self.assertEqual(self.api.statuses, [])
                self.assertEqual(self.api.workflow_dispatches, [])

    def test_watch_omitted_old_active_watcher_not_duplicate_and_never_publishes_success(self):
        """Omitted old active watcher skips dedupe (duplicate watcher possible), never success."""
        for case in ("chain", "publish_failure"):
            with self.subTest(case=case):
                self.api = FakeGitHubAPI(self.policy)
                self.clock = FakeClock(self.start_now)
                _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
                old_created = self.iso(self.start_now - timedelta(days=4))
                old_active = self.api.add_watchdog_run(
                    inputs["pr_number"],
                    inputs["head_sha"],
                    inputs["watchdog_key"],
                    inputs["chunk"],
                    status="waiting",
                    conclusion=None,
                    run_id=500,
                    created_at=old_created,
                )
                api = self.api

                def transition_before_waiting_query(context):
                    if (
                        context["filters"].get("status") == "waiting"
                        and old_active.get("status") == "waiting"
                    ):
                        old_active["status"] = "completed"
                        old_active["conclusion"] = "failure"

                api.watchdog_before_runs_page = transition_before_waiting_query
                if case == "publish_failure":
                    api.runs.clear()
                result = self.run_watch(inputs, current_run_id=900)
                self.assertNotEqual(result["action"], "duplicate")
                self.assertNotEqual(result["action"], "success")
                self.assertEqual(api.workflow_dispatches, [])
                self.assertFalse(any(status["state"] == "success" for status in api.statuses))
                self.assertFalse(
                    any(
                        old_active["id"] in call.get("returned_ids", [])
                        for call in api.watchdog_query_calls
                    )
                )
                if case == "chain":
                    self.assertEqual(result["action"], "chain")
                    self.assertEqual(result["next_chunk"], 2)
                    self.assertEqual(self.clock.sleeps, [19800])
                    self.assertEqual(api.statuses, [])
                else:
                    self.assertEqual(result["action"], "publish_failure")
                    self.assertIn("missing Security Scan run for head", result["reason"])
                    self.assertNotIn("next_chunk", result)
                    self.assertEqual(api.statuses, [])
                    published = self.run_publish(inputs, reason=result["reason"])
                    self.assertEqual(published["action"], "published")
                    self.assertEqual(published["state"], "failure")
                    self.assertTrue(api.statuses)
                    self.assertTrue(all(status["sha"] == HEAD for status in api.statuses))
                    self.assertEqual(api.statuses[-1]["state"], "failure")
                    self.assertIn("missing Security Scan run for head", api.statuses[-1]["description"])
                    self.assertFalse(any(status["state"] == "success" for status in api.statuses))

    def test_watch_omitted_old_active_queued_transition_not_duplicate_and_never_success(self):
        for case in ("chain", "publish_failure"):
            with self.subTest(case=case):
                self.api = FakeGitHubAPI(self.policy)
                self.clock = FakeClock(self.start_now)
                _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
                old_active, transition = self.install_queued_omission_old_active(
                    inputs, run_id=500
                )
                if case == "publish_failure":
                    self.api.runs.clear()
                result = self.run_watch(inputs, current_run_id=900)
                self.assertNotEqual(result["action"], "duplicate")
                self.assertNotEqual(result["action"], "success")
                self.assertEqual(self.api.workflow_dispatches, [])
                self.assertFalse(
                    any(status["state"] == "success" for status in self.api.statuses)
                )
                self.assert_queued_omission_sequence(
                    self.api, transition, old_active["id"], expected_cycles=1
                )
                if case == "chain":
                    self.assertEqual(result["action"], "chain")
                    self.assertEqual(result["next_chunk"], 2)
                    self.assertEqual(self.clock.sleeps, [19800])
                    self.assertEqual(self.api.statuses, [])
                else:
                    self.assertEqual(result["action"], "publish_failure")
                    self.assertIn("missing Security Scan run for head", result["reason"])
                    self.assertNotIn("next_chunk", result)
                    self.assertEqual(self.api.statuses, [])
                    published = self.run_publish(inputs, reason=result["reason"])
                    self.assertEqual(published["action"], "published")
                    self.assertEqual(published["state"], "failure")
                    self.assertEqual(len(self.api.statuses), 1)
                    status = self.api.statuses[-1]
                    self.assertEqual(status["sha"], HEAD)
                    self.assertEqual(status["state"], "failure")
                    self.assertEqual(status["context"], "security-policy")
                    self.assertIn("missing Security Scan run for head", status["description"])
                    self.assertFalse(
                        any(item["state"] == "success" for item in self.api.statuses)
                    )

    def test_watch_omitted_old_active_queued_transition_closed_or_moved_stops_without_write(self):
        for case in ("closed", "head_moved"):
            with self.subTest(case=case):
                self.api = FakeGitHubAPI(self.policy)
                self.clock = FakeClock(self.start_now)
                _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
                old_active, transition = self.install_queued_omission_old_active(
                    inputs, run_id=500
                )
                if case == "closed":
                    self.api.pulls[inputs["pr_number"]]["state"] = "closed"
                    expected_reason = "pr_not_open"
                else:
                    self.api.pulls[inputs["pr_number"]]["head"]["sha"] = MOVED_HEAD
                    expected_reason = "head_moved"
                result = self.run_watch(inputs, current_run_id=900)
                self.assertEqual(result["action"], "stop")
                self.assertEqual(result["reason"], expected_reason)
                self.assertEqual(self.api.statuses, [])
                self.assertEqual(self.api.workflow_dispatches, [])
                self.assert_queued_omission_sequence(
                    self.api, transition, old_active["id"], expected_cycles=1
                )
                published = self.run_publish(inputs, reason="still_valid")
                self.assertEqual(published["action"], "skipped")
                self.assertEqual(published["reason"], expected_reason)
                self.assertEqual(self.api.statuses, [])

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
        self.assertEqual(self.clock.sleeps, [2.0, 19800])
        window_gets = [
            path
            for method, path in self.api.calls
            if method == "GET"
            and "/actions/workflows/break-glass-watchdog.yml/runs" in path
            and "created=" in path
        ]
        self.assertEqual(len(window_gets), 2)
        self.assertTrue(all("page=1" in path for path in window_gets))
        window_calls = [
            call
            for call in self.api.watchdog_query_calls
            if "created" in call["filters"]
        ]
        self.assertEqual(
            [(call["page"], call["attempt"]) for call in window_calls],
            [(1, 1)],
        )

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
        self.assertNotIn("next_chunk", result)
        self.assertEqual(result["sleep_seconds"], 0)
        self.assertEqual(self.clock.sleeps, [])
        self.assertEqual(self.api.statuses, [])
        self.assertEqual(self.api.workflow_dispatches, [])

    def test_fractional_second_expiry_inside_chunk_sleeps_ceiling_and_publishes_failure(self):
        _exception, inputs = self.seed(expires_in_seconds=11)
        expires = common.parse_iso(inputs["expires_at"])
        self.clock.now = expires - timedelta(seconds=10.7)
        result = self.run_watch(inputs)
        self.assertEqual(result["action"], "publish_failure")
        self.assertIn("break-glass exception expired", result["reason"])
        self.assertNotIn("next_chunk", result)
        self.assertEqual(result["sleep_seconds"], 41)
        self.assertEqual(self.clock.sleeps, [41])
        self.assertEqual(self.api.statuses, [])
        self.assertEqual(self.api.workflow_dispatches, [])

    def test_expiry_exactly_at_chunk_limit_waits_through_margin_without_chain(self):
        _exception, inputs = self.seed(expires_in_seconds=19800)
        result = self.run_watch(inputs)
        self.assertEqual(result["action"], "publish_failure")
        self.assertIn("break-glass exception expired", result["reason"])
        self.assertNotIn("next_chunk", result)
        self.assertEqual(result["sleep_seconds"], 19830)
        self.assertEqual(self.clock.sleeps, [19830])
        self.assertEqual(self.api.statuses, [])
        self.assertEqual(self.api.workflow_dispatches, [])

    def test_chunk_tail_within_expiry_margin_waits_through_expiry_without_chain(self):
        _exception, inputs = self.seed(expires_in_seconds=19800 + 30)
        result = self.run_watch(inputs)
        self.assertEqual(result["action"], "publish_failure")
        self.assertIn("break-glass exception expired", result["reason"])
        self.assertNotIn("next_chunk", result)
        self.assertEqual(result["sleep_seconds"], 19860)
        self.assertEqual(self.clock.sleeps, [19800, 60])
        self.assertEqual(self.api.statuses, [])
        self.assertEqual(self.api.workflow_dispatches, [])

    def test_covering_chunk_sleep_not_advancing_clock_fails_closed(self):
        _exception, inputs = self.seed(expires_in_seconds=600)
        sleeps = []
        result = self.run_watch(inputs, sleep_fn=sleeps.append)
        self.assertEqual(result["action"], "publish_failure")
        self.assertEqual(result["reason"], "verification_failed")
        self.assertNotIn("next_chunk", result)
        self.assertEqual(result["sleep_seconds"], 0)
        self.assertEqual(sleeps, [630, 630, 630])
        self.assertEqual(self.api.statuses, [])
        self.assertEqual(self.api.workflow_dispatches, [])


class WatchdogDispatchandFinalizeTests(WatchdogTestCase):
    def test_chain_dispatch_http_error_is_unconfirmed(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600, chunk=2)
        current = self.api.add_watchdog_run(
            inputs["pr_number"],
            inputs["head_sha"],
            inputs["watchdog_key"],
            1,
            run_id=8100,
            status="in_progress",
            conclusion=None,
        )
        self.api.dispatch_fail_keys.add(inputs["watchdog_key"])
        env = {**self.env_for(inputs), "WATCHDOG_RUN_ID": str(current["id"])}
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            rc = break_glass_watchdog.main(
                ["--mode", "dispatch", "--security-dir", str(SECURITY_DIR)],
                client=self.api,
                now_fn=self.clock.now_fn,
                sleep_fn=lambda _s: None,
                env=env,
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
        current = self.api.add_watchdog_run(
            inputs["pr_number"],
            inputs["head_sha"],
            inputs["watchdog_key"],
            1,
            run_id=8101,
            status="in_progress",
            conclusion=None,
        )
        self.api.dispatch_creates_run = False
        env = {**self.env_for(inputs), "WATCHDOG_RUN_ID": str(current["id"])}
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            rc = break_glass_watchdog.main(
                ["--mode", "dispatch", "--security-dir", str(SECURITY_DIR)],
                client=self.api,
                now_fn=self.clock.now_fn,
                sleep_fn=lambda _s: None,
                env=env,
            )
        self.assertEqual(rc, 1)
        result = json.loads(stdout.getvalue())
        self.assertEqual(result["action"], "dispatch_failed")
        self.assertFalse(result["confirmed"])
        self.assertIn("watchdog_run_not_visible", result["error"])
        self.assertEqual(len(self.api.workflow_dispatches), 1)
        self.assertEqual(self.api.watchdog_runs, [current])
        self.assertEqual(self.api.statuses, [])

    def test_dispatch_missing_or_invalid_watchdog_run_id_is_invalid_input(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600, chunk=2)
        base_env = self.env_for(inputs)
        for override in (None, "0", "-1", "abc"):
            with self.subTest(run_id=override):
                env = dict(base_env)
                if override is None:
                    env.pop("WATCHDOG_RUN_ID", None)
                else:
                    env["WATCHDOG_RUN_ID"] = override
                api = FakeGitHubAPI(self.policy)
                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    rc = break_glass_watchdog.main(
                        ["--mode", "dispatch", "--security-dir", str(SECURITY_DIR)],
                        client=api,
                        now_fn=self.clock.now_fn,
                        sleep_fn=lambda _s: None,
                        env=env,
                    )
                self.assertEqual(rc, 2)
                payload = json.loads(stdout.getvalue())
                self.assertEqual(payload["action"], "invalid_input")
                self.assertEqual(payload["errors"], ["WATCHDOG_RUN_ID must be a positive integer"])
                self.assertEqual(api.calls, [])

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
        with self.subTest("wrong_workflow_id"):
            self.api = FakeGitHubAPI(self.policy)
            self.clock = FakeClock(self.start_now)
            _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
            run = self.api.add_watchdog_run(
                17, HEAD, inputs["watchdog_key"], inputs["chunk"],
                status="completed", conclusion="failure", workflow_id=470627721,
            )
            event_run = copy.deepcopy(run)
            event_run["workflow_id"] = WATCHDOG_WORKFLOW_ID
            result = self.run_supervise(run["id"], event={"workflow_run": event_run})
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
            event_run = copy.deepcopy(run)
            event_run["path"] = ".github/workflows/break-glass-watchdog.yml"
            result = self.run_supervise(run["id"], event={"workflow_run": event_run})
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

    def test_supervisor_omitted_old_active_watcher_publishes_failure_on_exact_sha(self):
        for conclusion in ("failure", "cancelled"):
            with self.subTest(conclusion=conclusion):
                self.api = FakeGitHubAPI(self.policy)
                self.clock = FakeClock(self.start_now)
                _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
                supervised = self.api.add_watchdog_run(
                    inputs["pr_number"],
                    inputs["head_sha"],
                    inputs["watchdog_key"],
                    inputs["chunk"],
                    status="completed",
                    conclusion=conclusion,
                    run_id=700,
                )
                old_created = self.iso(self.start_now - timedelta(days=4))
                old_active = self.api.add_watchdog_run(
                    inputs["pr_number"],
                    inputs["head_sha"],
                    inputs["watchdog_key"],
                    2,
                    status="waiting",
                    conclusion=None,
                    run_id=701,
                    created_at=old_created,
                )
                api = self.api

                def transition_before_waiting_query(context):
                    if (
                        context["filters"].get("status") == "waiting"
                        and old_active.get("status") == "waiting"
                    ):
                        old_active["status"] = "completed"
                        old_active["conclusion"] = "failure"

                api.watchdog_before_runs_page = transition_before_waiting_query
                result = self.run_supervise(supervised["id"])
                self.assertEqual(result["action"], "published")
                self.assertEqual(result["state"], "failure")
                self.assertIn(conclusion, result["description"])
                self.assertEqual(len(api.statuses), 1)
                self.assertEqual(api.statuses[-1]["state"], "failure")
                self.assertEqual(api.statuses[-1]["sha"], HEAD)
                self.assertTrue(all(status["sha"] == HEAD for status in api.statuses))
                self.assertFalse(any(status["state"] == "success" for status in api.statuses))
                self.assertFalse(
                    any(
                        old_active["id"] in call.get("returned_ids", [])
                        for call in api.watchdog_query_calls
                    )
                )

    def test_supervisor_omitted_old_active_queued_transition_publishes_failure_on_exact_sha(self):
        for conclusion in ("failure", "cancelled"):
            with self.subTest(conclusion=conclusion):
                self.api = FakeGitHubAPI(self.policy)
                self.clock = FakeClock(self.start_now)
                _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
                supervised = self.api.add_watchdog_run(
                    inputs["pr_number"],
                    inputs["head_sha"],
                    inputs["watchdog_key"],
                    inputs["chunk"],
                    status="completed",
                    conclusion=conclusion,
                    run_id=700,
                )
                old_active, transition = self.install_queued_omission_old_active(
                    inputs, run_id=701, chunk=2
                )
                result = self.run_supervise(supervised["id"])
                self.assertEqual(result["action"], "published")
                self.assertEqual(result["state"], "failure")
                self.assertIn(conclusion, result["description"])
                self.assertEqual(len(self.api.statuses), 1)
                status = self.api.statuses[-1]
                self.assertEqual(status["sha"], HEAD)
                self.assertEqual(status["state"], "failure")
                self.assertEqual(status["context"], "security-policy")
                self.assertIn(conclusion, status["description"])
                self.assertFalse(
                    any(item["state"] == "success" for item in self.api.statuses)
                )
                self.assert_queued_omission_sequence(
                    self.api, transition, old_active["id"], expected_cycles=1
                )
        with self.subTest(conclusion="success_safe_skip"):
            self.api = FakeGitHubAPI(self.policy)
            self.clock = FakeClock(self.start_now)
            _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
            supervised = self.api.add_watchdog_run(
                inputs["pr_number"],
                inputs["head_sha"],
                inputs["watchdog_key"],
                inputs["chunk"],
                status="completed",
                conclusion="success",
                run_id=702,
            )
            result = self.run_supervise(supervised["id"])
            self.assertEqual(result["action"], "skipped")
            self.assertEqual(result["reason"], "conclusion_success")
            self.assertEqual(self.api.statuses, [])

    def test_supervisor_omitted_old_active_queued_transition_closed_or_moved_skips_without_write(self):
        for case in ("closed", "head_moved"):
            with self.subTest(case=case):
                self.api = FakeGitHubAPI(self.policy)
                self.clock = FakeClock(self.start_now)
                _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
                supervised = self.api.add_watchdog_run(
                    inputs["pr_number"],
                    inputs["head_sha"],
                    inputs["watchdog_key"],
                    inputs["chunk"],
                    status="completed",
                    conclusion="failure",
                    run_id=700,
                )
                old_active, _transition = self.install_queued_omission_old_active(
                    inputs, run_id=701, chunk=2
                )
                if case == "closed":
                    self.api.pulls[inputs["pr_number"]]["state"] = "closed"
                    expected_reason = "pr_not_open"
                else:
                    self.api.pulls[inputs["pr_number"]]["head"]["sha"] = MOVED_HEAD
                    expected_reason = "head_moved"
                result = self.run_supervise(supervised["id"])
                self.assertEqual(result["action"], "skipped")
                self.assertEqual(result["reason"], expected_reason)
                self.assertEqual(self.api.statuses, [])
                self.assertEqual(self.api.workflow_dispatches, [])
                self.assertFalse(
                    any(
                        old_active["id"] in call.get("returned_ids", [])
                        for call in self.api.watchdog_query_calls
                    )
                )

    def test_supervisor_unreadable_run_and_pr_fail_visible(self):
        with self.subTest("run_unreadable"):
            self.api = FakeGitHubAPI(self.policy)
            self.clock = FakeClock(self.start_now)
            self.api.fail("GET", "/actions/runs/777")
            unreadable_event = {"workflow_run": {**load_bg5_fixture(), "id": 777}}
            result = self.run_supervise(777, event=unreadable_event)
            self.assertEqual(result["action"], "error")
            self.assertEqual(result["reason"], "run_unreadable")
            self.assertEqual(self.api.statuses, [])
            with tempfile.TemporaryDirectory() as tmp:
                event_path = Path(tmp) / "event.json"
                event_path.write_text(json.dumps(unreadable_event), encoding="utf-8")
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
                event_path.write_text(
                    json.dumps({"workflow_run": copy.deepcopy(run)}), encoding="utf-8"
                )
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

    def test_supervisor_workflow_lookup_failure_fails_closed_with_exit_1(self):
        fixture = load_bg5_fixture()
        self.api.workflow_lookup_failure = True
        result = break_glass_watchdog.run_supervise(
            self.api,
            self.policy,
            event_name="workflow_run",
            event={"workflow_run": copy.deepcopy(fixture)},
            now_fn=self.clock.now_fn,
            sleep_fn=lambda _s: None,
        )
        self.assertEqual(result["action"], "error")
        self.assertEqual(result["reason"], "workflow_unresolvable: PipelineError")
        self.assertEqual(self.api.statuses, [])

        with tempfile.TemporaryDirectory() as tmp:
            event_path = Path(tmp) / "event.json"
            event_path.write_text(
                json.dumps({"workflow_run": copy.deepcopy(fixture)}), encoding="utf-8"
            )
            env = {
                "GITHUB_EVENT_PATH": str(event_path),
                "EVENT_NAME": "workflow_run",
            }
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
        self.assertEqual(payload["reason"], "workflow_unresolvable: PipelineError")
        self.assertEqual(self.api.statuses, [])


class FixtureAfterDispatchAPI(FakeGitHubAPI):
    def __init__(self, policy, fixture):
        super().__init__(policy)
        self.fixture_after_dispatch = fixture
        self.dispatch_creates_run = False

    def request(self, method, path, payload=None, expected=(200,)):
        result = super().request(method, path, payload, expected)
        if method == "POST" and "/dispatches" in path:
            self.watchdog_runs.append(copy.deepcopy(self.fixture_after_dispatch))
        return result


class AfterDispatchRunsAPI(FakeGitHubAPI):
    def __init__(self, policy, runs):
        super().__init__(policy)
        self.runs_after_dispatch = runs
        self.dispatch_creates_run = False

    def request(self, method, path, payload=None, expected=(200,)):
        result = super().request(method, path, payload, expected)
        if method == "POST" and "/dispatches" in path:
            for run in self.runs_after_dispatch:
                self.watchdog_runs.append(copy.deepcopy(run))
        return result


class AfterDispatchResponseAPI(FakeGitHubAPI):
    def __init__(self, policy, runs_response=None, *, fail_runs=False):
        super().__init__(policy)
        self.dispatch_creates_run = False
        self.runs_response_after_dispatch = runs_response
        self.fail_runs_after_dispatch = fail_runs

    def request(self, method, path, payload=None, expected=(200,)):
        result = super().request(method, path, payload, expected)
        if method == "POST" and "/dispatches" in path:
            if self.fail_runs_after_dispatch:
                self.fail("GET", "break-glass-watchdog.yml/runs")
            elif self.runs_response_after_dispatch is not None:
                response = self.runs_response_after_dispatch
                self.watchdog_runs_response = (
                    copy.deepcopy(response)
                    if isinstance(response, (dict, list))
                    else response
                )
        return result


class RecordingWatchdogRunsAPI(FakeGitHubAPI):
    def __init__(self, policy):
        super().__init__(policy)
        self.watchdog_run_id_lists: list[list[int]] = []
        self.watchdog_run_queries: list[tuple[str, list[int]]] = []

    def request(self, method, path, payload=None, expected=(200,)):
        result = super().request(method, path, payload, expected)
        if method == "GET" and path.split("?", 1)[0].endswith("/runs"):
            runs = result.get("workflow_runs") if isinstance(result, dict) else None
            if isinstance(runs, list):
                ids = [
                    int(run["id"])
                    for run in runs
                    if isinstance(run, dict) and isinstance(run.get("id"), int)
                ]
                self.watchdog_run_id_lists.append(ids)
                self.watchdog_run_queries.append((path, ids))
        return result


class RealWatchdogRunFixtureTests(WatchdogTestCase):
    # The recorded fixture's created_at is 2026-12-27T18:21:37Z. Every clock read in this class
    # is pinned to the same instant seed_bg5() already uses, so the fixture stays inside the
    # 53.5 h inventory window regardless of the wall clock. The production window and the rest
    # of the WatchdogTestCase subclasses keep using the real clock.
    FIXED_NOW = "2026-12-27T19:00:00Z"

    def setUp(self):
        super().setUp()
        fixed_now = common.parse_iso(self.FIXED_NOW)
        for module in (common, publish_policy):
            patcher = mock.patch.object(module, "utcnow", return_value=fixed_now)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.fixed_now = fixed_now
        self.start_now = fixed_now
        self.clock = FakeClock(fixed_now)
        self.fixture = load_bg5_fixture()

    def descriptor(self, chunk=1):
        return {
            "pr_number": BG5_PR,
            "head_sha": BG5_SHA,
            "expires_at": BG5_EXCEPTION["expires_at"],
            "watchdog_key": BG5_KEY,
            "chunk": chunk,
        }

    def iso_from(self, value):
        return value.replace(microsecond=0).isoformat().replace("+00:00", "Z")

    def recent_iso(self, *, hours_ago: float = 1) -> str:
        return self.iso_from(common.utcnow() - timedelta(hours=hours_ago))

    def make_filler_run(self, run_id: int, *, created_at: str | None = None) -> dict:
        run = copy.deepcopy(self.fixture)
        run["id"] = int(run_id)
        run["name"] = f"Unrelated workflow run {run_id}"
        run["display_title"] = f"Unrelated workflow run {run_id}"
        run["head_branch"] = "develop"
        run["status"] = "completed"
        run["conclusion"] = "success"
        run["created_at"] = created_at or self.recent_iso()
        run["updated_at"] = run["created_at"]
        run["html_url"] = f"https://github.com/{REPO}/actions/runs/{run_id}"
        return run

    def make_valid_fixture_run(self, *, run_id: int = BG5_RUN_ID, created_at: str | None = None) -> dict:
        run = copy.deepcopy(self.fixture)
        run["id"] = int(run_id)
        if created_at is not None:
            run["created_at"] = created_at
            run["updated_at"] = created_at
        return run

    def inventory_with_fixture_at(self, fixture_index: int, total: int = 250) -> list[dict]:
        runs = []
        filler_id = 600000
        for index in range(total):
            if index == fixture_index:
                runs.append(copy.deepcopy(self.fixture))
            else:
                runs.append(self.make_filler_run(filler_id))
                filler_id += 1
        return runs

    def damaged_run_variants(self) -> list[tuple[str, dict]]:
        return [
            ("status_action_required", self.fixture_variant(status="action_required", conclusion=None)),
            ("status_action_required_conclusion", self.fixture_variant(status="action_required", conclusion="action_required")),
            ("missing_head_branch", self.fixture_variant(head_branch=MISSING)),
            ("null_head_branch", self.fixture_variant(head_branch=None)),
            ("empty_head_branch", self.fixture_variant(head_branch="")),
            ("completed_null_conclusion", self.fixture_variant(status="completed", conclusion=None)),
            ("completed_missing_conclusion", self.fixture_variant(status="completed", conclusion=MISSING)),
            ("queued_success_conclusion", self.fixture_variant(status="queued", conclusion="success")),
            ("in_progress_failure_conclusion", self.fixture_variant(status="in_progress", conclusion="failure")),
            ("status_mystery", self.fixture_variant(status="mystery_status", conclusion=None)),
            ("conclusion_mystery", self.fixture_variant(status="completed", conclusion="mystery_conclusion")),
            ("conclusion_successful", self.fixture_variant(status="completed", conclusion="successful")),
            ("missing_created_at", self.fixture_variant(created_at=MISSING)),
            ("invalid_created_at", self.fixture_variant(created_at="not-a-timestamp")),
            ("non_utc_created_at", self.fixture_variant(created_at="2026-12-27T18:21:37+00:00")),
        ]

    def mixture_runs(self, order: tuple[str, ...]) -> list[dict]:
        records = {
            "damaged": self.fixture_variant(head_branch=MISSING, id=52151666410),
            "foreign": self.make_filler_run(52151666411),
            "valid": self.make_valid_fixture_run(),
        }
        return [copy.deepcopy(records[name]) for name in order]

    def test_real_fixture_identity_parses_correlation_and_never_uses_name(self):
        self.assertEqual(self.fixture["name"], BG5_TITLE)
        self.assertEqual(self.fixture["display_title"], BG5_TITLE)
        self.assertTrue(publish_policy.watchdog_run_visible(self.fixture))
        expected = {
            "pr_number": BG5_PR,
            "head_sha": BG5_SHA,
            "watchdog_key": BG5_KEY,
            "chunk": 1,
        }
        self.assertEqual(
            publish_policy.watchdog_run_identity(
                self.policy, self.fixture, workflow_id=WATCHDOG_WORKFLOW_ID, repo=REPO
            ),
            expected,
        )
        workflow_name = copy.deepcopy(self.fixture)
        workflow_name["name"] = "Break-glass Watchdog"
        self.assertEqual(
            publish_policy.watchdog_run_identity(
                self.policy, workflow_name, workflow_id=WATCHDOG_WORKFLOW_ID, repo=REPO
            ),
            expected,
        )
        name_only = copy.deepcopy(self.fixture)
        name_only["name"] = BG5_TITLE
        name_only.pop("display_title")
        self.assertIsNone(
            publish_policy.watchdog_run_identity(
                self.policy, name_only, workflow_id=WATCHDOG_WORKFLOW_ID, repo=REPO
            )
        )
        title_mismatch = copy.deepcopy(self.fixture)
        title_mismatch["name"] = BG5_TITLE
        title_mismatch["display_title"] = "Break-glass Watchdog"
        self.assertIsNone(
            publish_policy.watchdog_run_identity(
                self.policy, title_mismatch, workflow_id=WATCHDOG_WORKFLOW_ID, repo=REPO
            )
        )

    def test_real_fixture_publisher_confirmation_after_dispatch(self):
        _exception, inputs = self.seed_bg5()
        descriptor = self.descriptor(inputs["chunk"])
        api = FixtureAfterDispatchAPI(self.policy, self.fixture)
        sleeps = []
        result = publish_policy.dispatch_and_confirm_watchdog(
            api, self.policy, descriptor, sleep_fn=sleeps.append
        )
        self.assertTrue(result["confirmed"])
        self.assertFalse(result["existing"])
        self.assertEqual(result["run_id"], BG5_RUN_ID)
        self.assertNotIn("error", result)
        self.assertEqual(sleeps, [])
        self.assertEqual(len(api.workflow_dispatches), 1)
        sent = api.workflow_dispatches[0]["inputs"]
        self.assertEqual(sent["pr_number"], str(BG5_PR))
        self.assertEqual(sent["head_sha"], BG5_SHA)
        self.assertEqual(sent["expires_at"], BG5_EXCEPTION["expires_at"])
        self.assertEqual(sent["watchdog_key"], BG5_KEY)
        self.assertEqual(sent["chunk"], "1")

    def _assert_confirmation_poll_window_only(self, api: FakeGitHubAPI) -> None:
        calls = list(api.calls)
        dispatch_index = next(
            index
            for index, (method, path) in enumerate(calls)
            if method == "POST" and path.endswith("/dispatches")
        )
        pre_runs = [
            path
            for method, path in calls[:dispatch_index]
            if method == "GET" and "break-glass-watchdog.yml/runs" in path
        ]
        post_runs = [
            path
            for method, path in calls[dispatch_index + 1 :]
            if method == "GET" and "break-glass-watchdog.yml/runs" in path
        ]
        self.assertTrue(pre_runs)
        self.assertTrue(post_runs)
        pre_queries = [parse_qs(urlparse(path).query) for path in pre_runs]
        self.assertTrue(
            any(
                "created" in query
                and "status" not in query
                and query.get("event") == ["workflow_dispatch"]
                for query in pre_queries
            )
        )
        pre_statuses = {
            query["status"][0] for query in pre_queries if "status" in query
        }
        self.assertEqual(pre_statuses, publish_policy.ACTIVE_WATCHDOG_STATUSES)
        for path in post_runs:
            query = parse_qs(urlparse(path).query)
            self.assertEqual(query.get("event"), ["workflow_dispatch"])
            self.assertIn("created", query)
            self.assertNotIn("status", query)

    def test_confirmation_poll_uses_only_created_window_query_publisher_and_chain(self):
        with self.subTest(dispatch="publisher"):
            self.seed_bg5()
            sleeps = []
            result = publish_policy.dispatch_and_confirm_watchdog(
                self.api,
                self.policy,
                self.descriptor(),
                sleep_fn=sleeps.append,
                max_attempts=2,
            )
            self.assertTrue(result["confirmed"])
            self.assertFalse(result["existing"])
            self.assertEqual(result["run_id"], 9000)
            self.assertEqual(sleeps, [])
            self._assert_confirmation_poll_window_only(self.api)

        with self.subTest(dispatch="chain"):
            self.seed_bg5()
            self.api.watchdog_runs.append(copy.deepcopy(self.fixture))
            inputs_next = {
                "pr_number": BG5_PR,
                "head_sha": BG5_SHA,
                "expires_at": BG5_EXCEPTION["expires_at"],
                "watchdog_key": BG5_KEY,
                "chunk": 2,
            }
            env = {
                **self.env_for(inputs_next),
                "WATCHDOG_RUN_ID": str(BG5_RUN_ID),
            }
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = break_glass_watchdog.main(
                    ["--mode", "dispatch", "--security-dir", str(SECURITY_DIR)],
                    client=self.api,
                    now_fn=self.clock.now_fn,
                    sleep_fn=lambda _seconds: None,
                    env=env,
                )
            self.assertEqual(rc, 0)
            result = json.loads(stdout.getvalue())
            self.assertEqual(result["action"], "dispatched")
            self.assertTrue(result["confirmed"])
            self.assertFalse(result["existing"])
            self.assertEqual(result["run_id"], 9000)
            self._assert_confirmation_poll_window_only(self.api)

    def test_confirmation_poll_window_only_confirms_new_run_without_status_query(self):
        self.seed_bg5()
        old_id = 52150000000
        old_created = self.iso_from(self.clock.now - timedelta(days=10))
        old_active = self.make_valid_fixture_run(run_id=old_id, created_at=old_created)
        old_active["status"] = "in_progress"
        old_active["conclusion"] = None
        self.api.watchdog_runs.append(copy.deepcopy(old_active))
        post_dispatch_calls: list[dict] = []
        unexpected_status_queries: list[dict] = []

        def observe_runs_query(context):
            if self.api.workflow_dispatches:
                post_dispatch_calls.append(context)
                if "status" in context["filters"]:
                    unexpected_status_queries.append(context)
                    raise common.PipelineError("unexpected status query after dispatch")

        self.api.watchdog_before_runs_page = observe_runs_query
        sleeps = []
        result = publish_policy.dispatch_and_confirm_watchdog(
            self.api,
            self.policy,
            self.descriptor(),
            sleep_fn=sleeps.append,
            max_attempts=2,
            allow_existing=False,
        )
        self.assertTrue(result["confirmed"])
        self.assertFalse(result["existing"])
        self.assertEqual(result["run_id"], 9000)
        self.assertNotEqual(result["run_id"], old_id)
        self.assertEqual(sleeps, [])
        self.assertEqual(unexpected_status_queries, [])
        self.assertTrue(post_dispatch_calls)
        for call in post_dispatch_calls:
            self.assertIn("created", call["filters"])
            self.assertNotIn("status", call["filters"])
            self.assertEqual(call["filters"].get("event"), "workflow_dispatch")
        self.assertTrue(any(9000 in call.get("returned_ids", []) for call in post_dispatch_calls))
        self.assertFalse(any(old_id in call.get("returned_ids", []) for call in post_dispatch_calls))

    def test_snapshot_omitted_old_active_cannot_be_falsely_confirmed_and_publishes_failure(self):
        self.seed_bg5()
        old_id = 52150000000
        old_created = self.iso_from(self.clock.now - timedelta(days=10))
        old_active = self.make_valid_fixture_run(run_id=old_id, created_at=old_created)
        old_active["status"] = "waiting"
        old_active["conclusion"] = None
        self.api.watchdog_runs.append(old_active)
        api = self.api

        def transition_before_waiting_query(context):
            if (
                context["filters"].get("status") == "waiting"
                and old_active.get("status") == "waiting"
            ):
                old_active["status"] = "completed"
                old_active["conclusion"] = "failure"

        api.watchdog_before_runs_page = transition_before_waiting_query
        api.dispatch_creates_run = False
        with mock.patch.object(publish_policy, "utcnow", return_value=self.clock.now):
            plan = publish_policy.build_plan(
                api,
                self.policy,
                "pull_request_review",
                {"pull_request": {"number": BG5_PR}},
                self.iso(self.clock.now),
                security_dir=SECURITY_DIR,
            )
        self.assertEqual(plan["items"][0]["state"], "success")
        confirmations = publish_policy.dispatch_plan_confirmations(
            api, self.policy, plan, sleep_fn=lambda _seconds: None
        )
        self.assertEqual(len(confirmations), 1)
        self.assertFalse(confirmations[0]["confirmed"])
        self.assertFalse(confirmations[0]["existing"])
        self.assertIsNone(confirmations[0]["run_id"])
        self.assertEqual(confirmations[0]["error"], "watchdog_run_not_visible")
        self.assertEqual(len(api.workflow_dispatches), 1)
        self.assertEqual(len(api.watchdog_runs), 1)
        self.assertEqual(api.watchdog_runs[0]["id"], old_id)
        self.assertEqual(api.watchdog_runs[0]["status"], "completed")
        self.assertEqual(api.watchdog_runs[0]["conclusion"], "failure")
        self.assertFalse(
            any(
                old_id in call.get("returned_ids", [])
                for call in api.watchdog_query_calls
            )
        )
        calls = list(api.calls)
        dispatch_index = next(
            index
            for index, (method, path) in enumerate(calls)
            if method == "POST" and path.endswith("/dispatches")
        )
        post_poll_queries = [
            parse_qs(urlparse(path).query)
            for method, path in calls[dispatch_index + 1 :]
            if method == "GET" and "break-glass-watchdog.yml/runs" in path
        ]
        self.assertEqual(len(post_poll_queries), 5)
        for query in post_poll_queries:
            self.assertEqual(query.get("event"), ["workflow_dispatch"])
            self.assertIn("created", query)
            self.assertNotIn("status", query)
        published = publish_policy.publish_plan(api, self.policy, plan, confirmations)
        self.assertEqual(published["results"][0]["state"], "failure")
        self.assertEqual(published["results"][0]["watchdog"], "not_confirmed")
        self.assertTrue(api.statuses)
        self.assertTrue(all(status["sha"] == BG5_SHA for status in api.statuses))
        self.assertFalse(any(status["state"] == "success" for status in api.statuses))
        self.assertEqual(api.statuses[-1]["state"], "failure")
        self.assertIn(
            "blocked: break-glass watchdog not confirmed",
            api.statuses[-1]["description"],
        )

    def test_real_fixture_publisher_reuses_existing_active_run_without_dispatch(self):
        _exception, inputs = self.seed_bg5()
        self.api.watchdog_runs.append(copy.deepcopy(self.fixture))
        sleeps = []
        result = publish_policy.dispatch_and_confirm_watchdog(
            self.api, self.policy, self.descriptor(inputs["chunk"]), sleep_fn=sleeps.append
        )
        self.assertTrue(result["confirmed"])
        self.assertTrue(result["existing"])
        self.assertEqual(result["run_id"], BG5_RUN_ID)
        self.assertEqual(sleeps, [])
        self.assertEqual(self.api.workflow_dispatches, [])
        self.assertEqual(len(self.api.watchdog_runs), 1)

    def test_real_fixture_is_not_duplicate_for_current_run_and_continues_chain(self):
        _exception, inputs = self.seed_bg5()
        self.api.watchdog_runs.append(copy.deepcopy(self.fixture))
        self.assertEqual(
            break_glass_watchdog._active_duplicate(
                self.api, self.policy, inputs, BG5_RUN_ID, sleep_fn=self.clock.sleep_fn
            ),
            "none",
        )
        result = self.run_watch(inputs, current_run_id=BG5_RUN_ID)
        self.assertEqual(result["action"], "chain")
        self.assertEqual(result["next_chunk"], 2)
        self.assertEqual(result["sleep_seconds"], 19800)
        self.assertEqual(self.clock.sleeps, [19800])
        self.assertEqual(self.api.statuses, [])
        self.assertEqual(self.api.workflow_dispatches, [])

    def test_real_fixture_absent_run_watch_continues_chain(self):
        _exception, inputs = self.seed_bg5()
        self.assertEqual(self.api.watchdog_runs, [])
        result = self.run_watch(inputs, current_run_id=BG5_RUN_ID)
        self.assertEqual(result["action"], "chain")
        self.assertEqual(result["next_chunk"], 2)
        self.assertEqual(result["sleep_seconds"], 19800)
        self.assertEqual(self.clock.sleeps, [19800])
        self.assertEqual(self.api.statuses, [])
        self.assertEqual(self.api.workflow_dispatches, [])

    def test_real_fixture_chain_dispatches_next_chunk_once_and_reuses_existing(self):
        _exception, inputs = self.seed_bg5()
        self.api.watchdog_runs.append(copy.deepcopy(self.fixture))
        inputs_next = {**inputs, "chunk": 2}
        env = {**self.env_for(inputs_next), "WATCHDOG_RUN_ID": str(BG5_RUN_ID)}
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            rc = break_glass_watchdog.main(
                ["--mode", "dispatch", "--security-dir", str(SECURITY_DIR)],
                client=self.api,
                now_fn=self.clock.now_fn,
                sleep_fn=lambda _s: None,
                env=env,
            )
        self.assertEqual(rc, 0)
        first = json.loads(stdout.getvalue())
        self.assertEqual(first["action"], "dispatched")
        self.assertTrue(first["confirmed"])
        self.assertFalse(first["existing"])
        self.assertEqual(first["chunk"], 2)
        self.assertEqual(len(self.api.workflow_dispatches), 1)
        sent = self.api.workflow_dispatches[0]["inputs"]
        self.assertEqual(sent["pr_number"], str(BG5_PR))
        self.assertEqual(sent["head_sha"], BG5_SHA)
        self.assertEqual(sent["watchdog_key"], BG5_KEY)
        self.assertEqual(sent["chunk"], "2")
        next_run_id = first["run_id"]
        self.assertEqual(len(self.api.watchdog_runs), 2)
        next_run = next(
            run for run in self.api.watchdog_runs if int(run["id"]) == int(next_run_id)
        )
        self.assertEqual(
            next_run["display_title"],
            publish_policy.watchdog_run_title(BG5_PR, BG5_SHA, BG5_KEY, 2),
        )
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            rc = break_glass_watchdog.main(
                ["--mode", "dispatch", "--security-dir", str(SECURITY_DIR)],
                client=self.api,
                now_fn=self.clock.now_fn,
                sleep_fn=lambda _s: None,
                env=env,
            )
        self.assertEqual(rc, 0)
        second = json.loads(stdout.getvalue())
        self.assertEqual(second["action"], "dispatched")
        self.assertTrue(second["confirmed"])
        self.assertTrue(second["existing"])
        self.assertEqual(second["run_id"], next_run_id)
        self.assertEqual(len(self.api.workflow_dispatches), 1)
        posts = [
            call for call in self.api.calls if call[0] == "POST" and call[1].endswith("/dispatches")
        ]
        self.assertEqual(len(posts), 1)
        self.assertEqual(self.api.statuses, [])

    def test_real_fixture_supervisor_accepts_custom_name_and_publishes_failure_for_cancelled_and_failure(self):
        for conclusion in ("cancelled", "failure"):
            with self.subTest(conclusion=conclusion):
                _exception, _inputs = self.seed_bg5()
                run = copy.deepcopy(self.fixture)
                run["status"] = "completed"
                run["conclusion"] = conclusion
                self.assertEqual(run["name"], run["display_title"])
                self.assertEqual(run["name"], BG5_TITLE)
                self.api.watchdog_runs.append(run)
                event = {"workflow_run": copy.deepcopy(run)}
                result = break_glass_watchdog.run_supervise(
                    self.api,
                    self.policy,
                    event_name="workflow_run",
                    event=event,
                    now_fn=self.clock.now_fn,
                    sleep_fn=self.clock.sleep_fn,
                )
                self.assertEqual(result["action"], "published")
                self.assertEqual(result["state"], "failure")
                self.assertIn(conclusion, result["description"])
                self.assertEqual(len(self.api.statuses), 1)
                self.assertEqual(self.api.statuses[-1]["sha"], BG5_SHA)
                self.assertEqual(self.api.statuses[-1]["state"], "failure")
                second = break_glass_watchdog.run_supervise(
                    self.api,
                    self.policy,
                    event_name="workflow_run",
                    event=event,
                    now_fn=self.clock.now_fn,
                    sleep_fn=self.clock.sleep_fn,
                )
                self.assertEqual(second["action"], "skipped")
                self.assertEqual(second["outcome"], "unchanged_skipped")
                self.assertEqual(len(self.api.statuses), 1)

    def test_real_fixture_incomplete_run_variants_fail_list_validation(self):
        for name, variant in self.incomplete_run_variants():
            with self.subTest(variant=name):
                api = FakeGitHubAPI(self.policy)
                api.watchdog_runs.append(copy.deepcopy(variant))
                entries, error = publish_policy.list_validated_watchdog_runs(api, self.policy)
                self.assertEqual(entries, [])
                self.assertEqual(error, "run_identity_incomplete")

    def test_real_fixture_foreign_run_variants_are_ignored_by_list_validation(self):
        for name, variant in self.foreign_run_variants():
            with self.subTest(variant=name):
                api = FakeGitHubAPI(self.policy)
                api.watchdog_runs.append(copy.deepcopy(variant))
                entries, error = publish_policy.list_validated_watchdog_runs(api, self.policy)
                self.assertEqual(entries, [])
                self.assertIsNone(error)

    def test_watchdog_runs_response_invalid_shapes_fail_closed_list_publisher_and_dedupe(self):
        descriptor = self.descriptor()
        inputs = {
            "pr_number": BG5_PR,
            "head_sha": BG5_SHA,
            "expires_at": BG5_EXCEPTION["expires_at"],
            "watchdog_key": BG5_KEY,
            "chunk": 1,
        }
        response_variants = [
            ("non_dict_list", ["not", "a", "dict"]),
            ("non_dict_string", "not-a-dict"),
            ("missing_workflow_runs", {}),
            ("workflow_runs_null", {"workflow_runs": None}),
            ("workflow_runs_non_list", {"workflow_runs": {"id": 1}}),
        ]
        for name, response in response_variants:
            with self.subTest(variant=name):
                api = FakeGitHubAPI(self.policy)
                api.watchdog_runs_response = copy.deepcopy(response)
                entries, error = publish_policy.list_validated_watchdog_runs(api, self.policy)
                self.assertEqual(entries, [])
                self.assertEqual(
                    error, "runs_unreadable: invalid watchdog runs response on page 1"
                )

                snapshot_api = FakeGitHubAPI(self.policy)
                snapshot_api.watchdog_runs_response = copy.deepcopy(response)
                sleeps = []
                result = publish_policy.dispatch_and_confirm_watchdog(
                    snapshot_api,
                    self.policy,
                    descriptor,
                    sleep_fn=sleeps.append,
                    max_attempts=2,
                    allow_existing=False,
                )
                self.assertFalse(result["confirmed"])
                self.assertEqual(
                    result["error"],
                    "existing_snapshot_failed: runs_unreadable: invalid watchdog runs response on page 1",
                )
                self.assertEqual(sleeps, [])
                self.assertEqual(snapshot_api.workflow_dispatches, [])
                self.assertFalse(any(method == "POST" for method, _ in snapshot_api.calls))

                confirm_api = AfterDispatchResponseAPI(
                    self.policy, runs_response=response
                )
                sleeps = []
                result = publish_policy.dispatch_and_confirm_watchdog(
                    confirm_api,
                    self.policy,
                    descriptor,
                    sleep_fn=sleeps.append,
                    max_attempts=2,
                    allow_existing=False,
                )
                self.assertFalse(result["confirmed"])
                self.assertEqual(result["error"], "watchdog_runs_unreadable")
                self.assertEqual(sleeps, [2.0])
                self.assertEqual(len(confirm_api.workflow_dispatches), 1)

                dedupe_api = FakeGitHubAPI(self.policy)
                dedupe_api.watchdog_runs_response = copy.deepcopy(response)
                sleeps = []
                result = break_glass_watchdog.run_watch(
                    dedupe_api,
                    self.policy,
                    inputs,
                    now_fn=self.clock.now_fn,
                    sleep_fn=sleeps.append,
                    current_run_id=999999,
                )
                self.assertEqual(result["action"], "publish_failure")
                self.assertEqual(result["reason"], "duplicate_check_failed")
                self.assertEqual(sleeps, [2.0, 2.0])
                self.assertEqual(dedupe_api.statuses, [])

    def test_list_validated_watchdog_runs_reports_read_errors(self):
        api = FakeGitHubAPI(self.policy)
        api.fail("GET", "break-glass-watchdog.yml/runs")
        entries, error = publish_policy.list_validated_watchdog_runs(api, self.policy)
        self.assertEqual(entries, [])
        self.assertEqual(
            error,
            "runs_unreadable: simulated API failure: GET break-glass-watchdog.yml/runs",
        )
        runs_calls = [
            path
            for method, path in api.calls
            if method == "GET" and "break-glass-watchdog.yml/runs" in path
        ]
        self.assertEqual(len(runs_calls), 1)

    def test_real_fixture_incomplete_run_variants_fail_publisher_snapshot_without_dispatch(self):
        descriptor = self.descriptor()
        for name, variant in self.incomplete_run_variants():
            with self.subTest(variant=name):
                api = FakeGitHubAPI(self.policy)
                api.dispatch_creates_run = False
                api.watchdog_runs.append(copy.deepcopy(variant))
                sleeps = []
                result = publish_policy.dispatch_and_confirm_watchdog(
                    api,
                    self.policy,
                    descriptor,
                    sleep_fn=sleeps.append,
                    max_attempts=2,
                    allow_existing=False,
                )
                self.assertFalse(result["confirmed"])
                self.assertFalse(result["existing"])
                self.assertEqual(result["run_id"], None)
                self.assertEqual(
                    result["error"], "existing_snapshot_failed: run_identity_incomplete"
                )
                self.assertEqual(sleeps, [])
                self.assertEqual(api.workflow_dispatches, [])
                self.assertFalse(any(method == "POST" for method, _ in api.calls))

    def test_real_fixture_damaged_run_after_dispatch_fails_confirmation_unverifiable(self):
        descriptor = self.descriptor()
        for name, variant in self.incomplete_run_variants():
            with self.subTest(variant=name):
                api = AfterDispatchRunsAPI(self.policy, [copy.deepcopy(variant)])
                sleeps = []
                result = publish_policy.dispatch_and_confirm_watchdog(
                    api,
                    self.policy,
                    descriptor,
                    sleep_fn=sleeps.append,
                    max_attempts=2,
                    allow_existing=False,
                )
                self.assertFalse(result["confirmed"])
                self.assertFalse(result["existing"])
                self.assertEqual(result["run_id"], None)
                self.assertEqual(result["error"], "watchdog_runs_unverifiable")
                self.assertEqual(sleeps, [2.0])
                self.assertEqual(len(api.workflow_dispatches), 1)

    def test_real_fixture_foreign_only_runs_are_ignored_and_publisher_dispatches_new_run(self):
        descriptor = self.descriptor()
        for name, variant in self.foreign_run_variants():
            with self.subTest(variant=name):
                api = FakeGitHubAPI(self.policy)
                api.watchdog_runs.append(copy.deepcopy(variant))
                sleeps = []
                result = publish_policy.dispatch_and_confirm_watchdog(
                    api,
                    self.policy,
                    descriptor,
                    sleep_fn=sleeps.append,
                    max_attempts=2,
                )
                self.assertTrue(result["confirmed"])
                self.assertFalse(result["existing"])
                self.assertNotEqual(result["run_id"], variant["id"])
                self.assertEqual(result["run_id"], 9000)
                self.assertNotIn("error", result)
                self.assertEqual(sleeps, [])
                self.assertEqual(len(api.workflow_dispatches), 1)
                self.assertEqual(len(api.watchdog_runs), 2)

                not_visible_api = FakeGitHubAPI(self.policy)
                not_visible_api.watchdog_runs.append(copy.deepcopy(variant))
                not_visible_api.dispatch_creates_run = False
                sleeps = []
                result = publish_policy.dispatch_and_confirm_watchdog(
                    not_visible_api,
                    self.policy,
                    descriptor,
                    sleep_fn=sleeps.append,
                    max_attempts=2,
                )
                self.assertFalse(result["confirmed"])
                self.assertFalse(result["existing"])
                self.assertIsNone(result["run_id"])
                self.assertEqual(result["error"], "watchdog_run_not_visible")
                self.assertEqual(sleeps, [2.0])
                self.assertEqual(len(not_visible_api.workflow_dispatches), 1)

    def test_real_fixture_correlation_mismatch_variants_do_not_confirm_publisher(self):
        descriptor = self.descriptor()
        for name, variant in self.correlation_mismatch_variants():
            with self.subTest(variant=name):
                api = FakeGitHubAPI(self.policy)
                api.dispatch_creates_run = False
                api.watchdog_runs.append(copy.deepcopy(variant))
                sleeps = []
                result = publish_policy.dispatch_and_confirm_watchdog(
                    api,
                    self.policy,
                    descriptor,
                    sleep_fn=sleeps.append,
                    max_attempts=2,
                    allow_existing=False,
                )
                self.assertFalse(result["confirmed"])
                self.assertEqual(result["run_id"], None)
                self.assertEqual(result["error"], "watchdog_run_not_visible")
                self.assertEqual(sleeps, [2.0])
                self.assertEqual(len(api.workflow_dispatches), 1)

    def test_real_fixture_incomplete_run_variants_fail_publisher_active_lookup(self):
        descriptor = self.descriptor()
        for name, variant in self.incomplete_run_variants():
            with self.subTest(variant=name):
                api = FakeGitHubAPI(self.policy)
                api.watchdog_runs.append(copy.deepcopy(variant))
                sleeps = []
                result = publish_policy.dispatch_and_confirm_watchdog(
                    api,
                    self.policy,
                    descriptor,
                    sleep_fn=sleeps.append,
                    max_attempts=2,
                )
                self.assertFalse(result["confirmed"])
                self.assertEqual(
                    result["error"], "active_lookup_failed: run_identity_incomplete"
                )
                self.assertEqual(sleeps, [2.0, 2.0])
                self.assertEqual(api.workflow_dispatches, [])

    def test_real_fixture_publisher_confirmation_fails_closed_when_not_visible_or_unreadable(self):
        descriptor = self.descriptor()
        with self.subTest(case="empty"):
            api = FakeGitHubAPI(self.policy)
            api.dispatch_creates_run = False
            sleeps = []
            result = publish_policy.dispatch_and_confirm_watchdog(
                api,
                self.policy,
                descriptor,
                sleep_fn=sleeps.append,
                max_attempts=2,
                allow_existing=False,
            )
            self.assertFalse(result["confirmed"])
            self.assertEqual(result["error"], "watchdog_run_not_visible")
            self.assertEqual(sleeps, [2.0])
            self.assertEqual(len(api.workflow_dispatches), 1)
        with self.subTest(case="snapshot_list_error"):
            api = FakeGitHubAPI(self.policy)
            api.fail("GET", "break-glass-watchdog.yml/runs")
            sleeps = []
            result = publish_policy.dispatch_and_confirm_watchdog(
                api,
                self.policy,
                descriptor,
                sleep_fn=sleeps.append,
                max_attempts=2,
                allow_existing=False,
            )
            self.assertFalse(result["confirmed"])
            self.assertEqual(
                result["error"],
                "existing_snapshot_failed: runs_unreadable: simulated API failure: GET break-glass-watchdog.yml/runs",
            )
            self.assertEqual(sleeps, [])
            self.assertEqual(api.workflow_dispatches, [])
            self.assertFalse(any(method == "POST" for method, _ in api.calls))
        with self.subTest(case="post_dispatch_list_error"):
            api = AfterDispatchResponseAPI(self.policy, fail_runs=True)
            sleeps = []
            result = publish_policy.dispatch_and_confirm_watchdog(
                api,
                self.policy,
                descriptor,
                sleep_fn=sleeps.append,
                max_attempts=2,
                allow_existing=False,
            )
            self.assertFalse(result["confirmed"])
            self.assertEqual(result["error"], "watchdog_runs_unreadable")
            self.assertEqual(sleeps, [2.0])
            self.assertEqual(len(api.workflow_dispatches), 1)

    def test_real_fixture_incomplete_run_variants_fail_dedupe_closed(self):
        inputs = {
            "pr_number": BG5_PR,
            "head_sha": BG5_SHA,
            "expires_at": BG5_EXCEPTION["expires_at"],
            "watchdog_key": BG5_KEY,
            "chunk": 1,
        }
        for name, variant in self.incomplete_run_variants():
            with self.subTest(variant=name):
                api = FakeGitHubAPI(self.policy)
                api.watchdog_runs.append(copy.deepcopy(variant))
                sleeps = []
                result = break_glass_watchdog.run_watch(
                    api,
                    self.policy,
                    inputs,
                    now_fn=self.clock.now_fn,
                    sleep_fn=sleeps.append,
                    current_run_id=999999,
                )
                self.assertEqual(result["action"], "publish_failure")
                self.assertEqual(result["reason"], "duplicate_check_failed")
                self.assertEqual(result["sleep_seconds"], 0)
                self.assertNotIn("next_chunk", result)
                self.assertEqual(sleeps, [2.0, 2.0])
                self.assertEqual(api.statuses, [])
                self.assertEqual(api.workflow_dispatches, [])

    def test_real_fixture_foreign_only_runs_do_not_block_watch_chain(self):
        for name, variant in self.foreign_run_variants():
            with self.subTest(variant=name):
                _exception, inputs = self.seed_bg5()
                self.api.watchdog_runs.append(copy.deepcopy(variant))
                entries, error = publish_policy.list_validated_watchdog_runs(
                    self.api, self.policy
                )
                self.assertEqual(entries, [])
                self.assertIsNone(error)
                result = self.run_watch(inputs, current_run_id=BG5_RUN_ID + 1)
                self.assertEqual(result["action"], "chain")
                self.assertEqual(result["next_chunk"], 2)
                self.assertEqual(result["sleep_seconds"], 19800)
                self.assertEqual(self.api.statuses, [])
                self.assertEqual(self.api.workflow_dispatches, [])

    def test_real_fixture_correlation_mismatch_variants_do_not_block_watch_chain(self):
        for name, variant in self.correlation_mismatch_variants():
            with self.subTest(variant=name):
                _exception, inputs = self.seed_bg5()
                self.api.watchdog_runs.append(copy.deepcopy(variant))
                entries, error = publish_policy.list_validated_watchdog_runs(
                    self.api, self.policy
                )
                self.assertEqual(error, None)
                self.assertEqual(len(entries), 1)
                result = self.run_watch(inputs, current_run_id=999999)
                self.assertEqual(result["action"], "chain")
                self.assertEqual(result["next_chunk"], 2)
                self.assertEqual(self.api.statuses, [])
                self.assertEqual(self.api.workflow_dispatches, [])

    def test_real_fixture_supervisor_rejects_invalid_event_variants(self):
        variants = self.incomplete_run_variants() + self.foreign_run_variants()
        for name, variant in variants:
            with self.subTest(variant=name):
                api = FakeGitHubAPI(self.policy)
                result = break_glass_watchdog.run_supervise(
                    api,
                    self.policy,
                    event_name="workflow_run",
                    event={"workflow_run": copy.deepcopy(variant)},
                    now_fn=self.clock.now_fn,
                    sleep_fn=lambda _s: None,
                )
                if name in ("missing_repository", "missing_repository_full_name"):
                    self.assertEqual(result["action"], "error")
                    self.assertEqual(result["reason"], "run_unreadable")
                else:
                    self.assertEqual(result["action"], "skipped")
                    self.assertEqual(result["reason"], "invalid_event")
                self.assertEqual(api.statuses, [])
                allowed_paths = {
                    f"/repos/{REPO}/actions/workflows/break-glass-watchdog.yml",
                    f"/repos/{REPO}/actions/runs/{BG5_RUN_ID}",
                }
                self.assertTrue(
                    all(method == "GET" and path in allowed_paths for method, path in api.calls)
                )

    def test_real_fixture_supervisor_rejects_mutated_fetched_run_variants(self):
        event = {"workflow_run": copy.deepcopy(self.fixture)}
        variants = (
            self.incomplete_run_variants()
            + self.foreign_run_variants()
            + self.correlation_mismatch_variants()
        )
        for name, variant in variants:
            with self.subTest(variant=name):
                api = FakeGitHubAPI(self.policy)
                api.run_response_overrides[BG5_RUN_ID] = copy.deepcopy(variant)
                result = break_glass_watchdog.run_supervise(
                    api,
                    self.policy,
                    event_name="workflow_run",
                    event=copy.deepcopy(event),
                    now_fn=self.clock.now_fn,
                    sleep_fn=lambda _s: None,
                )
                if name == "non_dict_run":
                    self.assertEqual(result["action"], "error")
                    self.assertEqual(result["reason"], "run_unreadable")
                else:
                    self.assertEqual(result["action"], "skipped")
                    self.assertEqual(result["reason"], "unverified_run")
                self.assertEqual(api.statuses, [])

    def test_real_fixture_supervisor_rejects_event_and_fetched_run_mismatch(self):
        base = copy.deepcopy(self.fixture)
        completed_event = copy.deepcopy(base)
        completed_event["status"] = "completed"
        completed_event["conclusion"] = "failure"
        completed_fetched = copy.deepcopy(base)
        completed_fetched["status"] = "completed"
        completed_fetched["conclusion"] = "cancelled"
        cases = [
            ("head_sha", copy.deepcopy(base), {**copy.deepcopy(base), "head_sha": "1" * 40}),
            (
                "status",
                copy.deepcopy(base),
                {**copy.deepcopy(base), "status": "completed", "conclusion": "cancelled"},
            ),
            ("conclusion", completed_event, completed_fetched),
        ]
        for name, event_run, fetched_run in cases:
            with self.subTest(case=name):
                api = FakeGitHubAPI(self.policy)
                api.run_response_overrides[BG5_RUN_ID] = copy.deepcopy(fetched_run)
                result = break_glass_watchdog.run_supervise(
                    api,
                    self.policy,
                    event_name="workflow_run",
                    event={"workflow_run": event_run},
                    now_fn=self.clock.now_fn,
                    sleep_fn=lambda _s: None,
                )
                self.assertEqual(result["action"], "skipped")
                self.assertEqual(result["reason"], "unverified_run")
                self.assertEqual(api.statuses, [])

    def test_real_fixture_chain_rejects_unverified_current_run_variants(self):
        descriptor = self.descriptor(chunk=2)
        variants = (
            self.incomplete_run_variants()
            + self.foreign_run_variants()
            + self.correlation_mismatch_variants()
        )
        for name, variant in variants:
            with self.subTest(variant=name):
                api = FakeGitHubAPI(self.policy)
                api.run_response_overrides[BG5_RUN_ID] = copy.deepcopy(variant)
                sleeps = []
                result = publish_policy.dispatch_and_confirm_watchdog(
                    api,
                    self.policy,
                    descriptor,
                    sleep_fn=sleeps.append,
                    allow_existing=False,
                    current_run_id=BG5_RUN_ID,
                    require_current_identity=True,
                )
                self.assertFalse(result["confirmed"])
                self.assertEqual(result["error"], "current_run_unverified")
                self.assertEqual(sleeps, [])
                self.assertEqual(api.workflow_dispatches, [])
                self.assertFalse(any(method == "POST" for method, _ in api.calls))

    def test_real_fixture_chain_reports_unreadable_current_run_without_dispatch(self):
        api = FakeGitHubAPI(self.policy)
        api.fail("GET", f"/actions/runs/{BG5_RUN_ID}")
        sleeps = []
        result = publish_policy.dispatch_and_confirm_watchdog(
            api,
            self.policy,
            self.descriptor(chunk=2),
            sleep_fn=sleeps.append,
            allow_existing=False,
            current_run_id=BG5_RUN_ID,
            require_current_identity=True,
        )
        self.assertFalse(result["confirmed"])
        self.assertEqual(result["error"], "current_run_unreadable")
        self.assertEqual(sleeps, [2.0, 2.0])
        self.assertEqual(api.workflow_dispatches, [])
        self.assertFalse(any(method == "POST" for method, _ in api.calls))

    def test_foreign_complete_run_alongside_valid_fixture_list_publisher_and_dedupe(self):
        expected_identity = {
            "pr_number": BG5_PR,
            "head_sha": BG5_SHA,
            "watchdog_key": BG5_KEY,
            "chunk": 1,
        }
        descriptor = self.descriptor()
        inputs = {
            "pr_number": BG5_PR,
            "head_sha": BG5_SHA,
            "expires_at": BG5_EXCEPTION["expires_at"],
            "watchdog_key": BG5_KEY,
            "chunk": 1,
        }
        for name, raw_variant in self.foreign_run_variants():
            with self.subTest(variant=name):
                foreign = copy.deepcopy(raw_variant)
                foreign["id"] = 52151666409
                api = FakeGitHubAPI(self.policy)
                api.watchdog_runs.extend([copy.deepcopy(self.fixture), copy.deepcopy(foreign)])
                entries, error = publish_policy.list_validated_watchdog_runs(api, self.policy)
                self.assertIsNone(error)
                self.assertEqual(len(entries), 1)
                self.assertEqual(entries[0]["run"]["id"], BG5_RUN_ID)
                self.assertEqual(entries[0]["identity"], expected_identity)

                existing_api = FakeGitHubAPI(self.policy)
                existing_api.watchdog_runs.extend(
                    [copy.deepcopy(self.fixture), copy.deepcopy(foreign)]
                )
                sleeps = []
                result = publish_policy.dispatch_and_confirm_watchdog(
                    existing_api,
                    self.policy,
                    descriptor,
                    sleep_fn=sleeps.append,
                    max_attempts=2,
                )
                self.assertTrue(result["confirmed"])
                self.assertTrue(result["existing"])
                self.assertEqual(result["run_id"], BG5_RUN_ID)
                self.assertEqual(sleeps, [])
                self.assertEqual(existing_api.workflow_dispatches, [])

                confirm_api = AfterDispatchRunsAPI(self.policy, [copy.deepcopy(self.fixture)])
                confirm_api.watchdog_runs.append(copy.deepcopy(foreign))
                sleeps = []
                result = publish_policy.dispatch_and_confirm_watchdog(
                    confirm_api,
                    self.policy,
                    descriptor,
                    sleep_fn=sleeps.append,
                    max_attempts=2,
                    allow_existing=False,
                )
                self.assertTrue(result["confirmed"])
                self.assertFalse(result["existing"])
                self.assertEqual(result["run_id"], BG5_RUN_ID)
                self.assertEqual(sleeps, [])
                self.assertEqual(len(confirm_api.workflow_dispatches), 1)

                for status, conclusion in (
                    ("in_progress", None),
                    ("completed", "success"),
                ):
                    with self.subTest(dedupe_state=status, variant=name):
                        dedupe_api = FakeGitHubAPI(self.policy)
                        valid = copy.deepcopy(self.fixture)
                        valid["status"] = status
                        valid["conclusion"] = conclusion
                        dedupe_api.watchdog_runs.extend(
                            [valid, copy.deepcopy(foreign)]
                        )
                        sleeps = []
                        result = break_glass_watchdog.run_watch(
                            dedupe_api,
                            self.policy,
                            inputs,
                            now_fn=self.clock.now_fn,
                            sleep_fn=sleeps.append,
                            current_run_id=BG5_RUN_ID + 1,
                        )
                        self.assertEqual(result["action"], "duplicate")
                        self.assertEqual(result["reason"], "duplicate")
                        self.assertEqual(sleeps, [])
                        self.assertEqual(dedupe_api.workflow_dispatches, [])

    def test_old_failed_or_cancelled_run_does_not_confirm_when_new_run_not_visible(self):
        inputs = {
            "pr_number": BG5_PR,
            "head_sha": BG5_SHA,
            "expires_at": BG5_EXCEPTION["expires_at"],
            "watchdog_key": BG5_KEY,
            "chunk": 1,
        }
        old_id = 52150000000
        for conclusion in ("failure", "cancelled"):
            with self.subTest(conclusion=conclusion):
                api = FakeGitHubAPI(self.policy)
                api.add_watchdog_run(
                    BG5_PR,
                    BG5_SHA,
                    BG5_KEY,
                    1,
                    status="completed",
                    conclusion=conclusion,
                    run_id=old_id,
                )
                api.dispatch_creates_run = False
                sleeps = []
                result = publish_policy.dispatch_and_confirm_watchdog(
                    api,
                    self.policy,
                    self.descriptor(),
                    sleep_fn=sleeps.append,
                    max_attempts=2,
                )
                self.assertFalse(result["confirmed"])
                self.assertFalse(result["existing"])
                self.assertIsNone(result["run_id"])
                self.assertEqual(result["error"], "watchdog_run_not_visible")
                self.assertEqual(sleeps, [2.0])
                self.assertEqual(len(api.workflow_dispatches), 1)
                self.assertEqual(api.statuses, [])
                self.assertFalse(
                    any(method == "POST" and "/statuses/" in path for method, path in api.calls)
                )

                _exception, inputs = self.seed_bg5()
                self.api.watchdog_runs.append(copy.deepcopy(self.fixture))
                self.api.add_watchdog_run(
                    BG5_PR,
                    BG5_SHA,
                    BG5_KEY,
                    2,
                    status="completed",
                    conclusion=conclusion,
                    run_id=old_id,
                )
                self.api.dispatch_creates_run = False
                inputs_next = {**inputs, "chunk": 2}
                env = {**self.env_for(inputs_next), "WATCHDOG_RUN_ID": str(BG5_RUN_ID)}
                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    rc = break_glass_watchdog.main(
                        ["--mode", "dispatch", "--security-dir", str(SECURITY_DIR)],
                        client=self.api,
                        now_fn=self.clock.now_fn,
                        sleep_fn=self.clock.sleep_fn,
                        env=env,
                    )
                self.assertEqual(rc, 1)
                dispatch_result = json.loads(stdout.getvalue())
                self.assertEqual(dispatch_result["action"], "dispatch_failed")
                self.assertFalse(dispatch_result["confirmed"])
                self.assertEqual(dispatch_result["error"], "watchdog_run_not_visible")
                self.assertEqual(len(self.api.workflow_dispatches), 1)
                self.assertEqual(self.api.statuses, [])

                finalize_result = self.run_finalize(
                    inputs,
                    watch_result="success",
                    publish_result="skipped",
                    chain_result="failure",
                    watch_action="chain",
                    watch_reason="still_valid",
                )
                self.assertEqual(finalize_result["action"], "published")
                self.assertEqual(finalize_result["state"], "failure")
                self.assertIn("chain_dispatch_failed", finalize_result["description"])
                self.assertEqual(self.api.statuses[-1]["sha"], BG5_SHA)
                self.assertEqual(self.api.statuses[-1]["state"], "failure")
                self.assertFalse(any(s["state"] == "success" for s in self.api.statuses))

    def test_new_run_visible_after_post_confirms_only_new_run(self):
        old_id = 52150000000
        new_states = (
            ("queued", None),
            ("in_progress", None),
            ("completed", "success"),
        )
        for conclusion in ("failure", "cancelled"):
            for new_status, new_conclusion in new_states:
                with self.subTest(conclusion=conclusion, new_status=new_status):
                    api = FakeGitHubAPI(self.policy)
                    api.add_watchdog_run(
                        BG5_PR,
                        BG5_SHA,
                        BG5_KEY,
                        1,
                        status="completed",
                        conclusion=conclusion,
                        run_id=old_id,
                    )
                    api.dispatch_run_status = new_status
                    api.dispatch_run_conclusion = new_conclusion
                    sleeps = []
                    result = publish_policy.dispatch_and_confirm_watchdog(
                        api,
                        self.policy,
                        self.descriptor(),
                        sleep_fn=sleeps.append,
                        max_attempts=2,
                    )
                    new_runs = [
                        run for run in api.watchdog_runs if int(run["id"]) != old_id
                    ]
                    self.assertEqual(len(new_runs), 1)
                    new_id = int(new_runs[0]["id"])
                    self.assertNotEqual(new_id, old_id)
                    self.assertTrue(result["confirmed"])
                    self.assertFalse(result["existing"])
                    self.assertEqual(result["run_id"], new_id)
                    self.assertNotIn("error", result)
                    self.assertEqual(sleeps, [])
                    self.assertEqual(len(api.workflow_dispatches), 1)

    def test_both_generations_in_same_response_confirms_only_new_publisher_and_chain(self):
        old_id = 52150000000
        new_states = (
            ("queued", None),
            ("in_progress", None),
            ("completed", "success"),
        )
        for conclusion in ("failure", "cancelled"):
            for new_status, new_conclusion in new_states:
                with self.subTest(
                    dispatch="publisher",
                    conclusion=conclusion,
                    new_status=new_status,
                ):
                    api = RecordingWatchdogRunsAPI(self.policy)
                    api.add_watchdog_run(
                        BG5_PR,
                        BG5_SHA,
                        BG5_KEY,
                        1,
                        status="completed",
                        conclusion=conclusion,
                        run_id=old_id,
                    )
                    api.dispatch_run_status = new_status
                    api.dispatch_run_conclusion = new_conclusion
                    sleeps = []
                    result = publish_policy.dispatch_and_confirm_watchdog(
                        api,
                        self.policy,
                        self.descriptor(),
                        sleep_fn=sleeps.append,
                        max_attempts=2,
                    )
                    new_runs = [
                        run for run in api.watchdog_runs if int(run["id"]) != old_id
                    ]
                    self.assertEqual(len(new_runs), 1)
                    new_id = int(new_runs[0]["id"])
                    self.assertNotEqual(new_id, old_id)
                    self.assertTrue(result["confirmed"])
                    self.assertFalse(result["existing"])
                    self.assertEqual(result["run_id"], new_id)
                    self.assertEqual(sleeps, [])
                    self.assertEqual(len(api.workflow_dispatches), 1)
                    self.assertTrue(api.watchdog_run_id_lists)
                    self.assertEqual(api.watchdog_run_id_lists[0], [old_id])
                    confirmation_ids = {
                        run_id
                        for ids in api.watchdog_run_id_lists[-6:]
                        for run_id in ids
                    }
                    self.assertIn(old_id, confirmation_ids)
                    self.assertIn(new_id, confirmation_ids)

                with self.subTest(
                    dispatch="chain",
                    conclusion=conclusion,
                    new_status=new_status,
                ):
                    api = RecordingWatchdogRunsAPI(self.policy)
                    api.watchdog_runs.append(copy.deepcopy(self.fixture))
                    api.add_watchdog_run(
                        BG5_PR,
                        BG5_SHA,
                        BG5_KEY,
                        2,
                        status="completed",
                        conclusion=conclusion,
                        run_id=old_id,
                    )
                    api.dispatch_run_status = new_status
                    api.dispatch_run_conclusion = new_conclusion
                    inputs_next = {
                        "pr_number": BG5_PR,
                        "head_sha": BG5_SHA,
                        "expires_at": BG5_EXCEPTION["expires_at"],
                        "watchdog_key": BG5_KEY,
                        "chunk": 2,
                    }
                    env = {
                        **self.env_for(inputs_next),
                        "WATCHDOG_RUN_ID": str(BG5_RUN_ID),
                    }
                    stdout = io.StringIO()
                    with contextlib.redirect_stdout(stdout):
                        rc = break_glass_watchdog.main(
                            ["--mode", "dispatch", "--security-dir", str(SECURITY_DIR)],
                            client=api,
                            now_fn=self.clock.now_fn,
                            sleep_fn=lambda _s: None,
                            env=env,
                        )
                    self.assertEqual(rc, 0)
                    result = json.loads(stdout.getvalue())
                    new_runs = [
                        run
                        for run in api.watchdog_runs
                        if int(run["id"]) not in (BG5_RUN_ID, old_id)
                    ]
                    self.assertEqual(len(new_runs), 1)
                    new_id = int(new_runs[0]["id"])
                    self.assertNotEqual(new_id, old_id)
                    self.assertNotEqual(new_id, BG5_RUN_ID)
                    self.assertEqual(result["action"], "dispatched")
                    self.assertTrue(result["confirmed"])
                    self.assertFalse(result["existing"])
                    self.assertEqual(result["run_id"], new_id)
                    self.assertEqual(len(api.workflow_dispatches), 1)
                    self.assertTrue(api.watchdog_run_id_lists)
                    self.assertIn(old_id, api.watchdog_run_id_lists[0])
                    self.assertNotIn(new_id, api.watchdog_run_id_lists[0])
                    confirmation_ids = {
                        run_id
                        for ids in api.watchdog_run_id_lists[-6:]
                        for run_id in ids
                    }
                    self.assertIn(old_id, confirmation_ids)
                    self.assertIn(new_id, confirmation_ids)

    def test_workflow_id_resolved_from_api_without_policy_edit(self):
        self.assertNotIn("workflow_id", self.policy["break_glass"]["watchdog"])
        expected_identity = {
            "pr_number": BG5_PR,
            "head_sha": BG5_SHA,
            "watchdog_key": BG5_KEY,
            "chunk": 1,
        }
        variant = self.fixture_variant(workflow_id=999999)
        api = FakeGitHubAPI(self.policy)
        api.workflow_lookup_id = 999999
        api.watchdog_runs.append(copy.deepcopy(variant))
        resolved, error = publish_policy.resolve_watchdog_workflow_id(api, self.policy)
        self.assertEqual((resolved, error), (999999, None))
        entries, error = publish_policy.list_validated_watchdog_runs(api, self.policy)
        self.assertIsNone(error)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["identity"], expected_identity)

        stale_api = FakeGitHubAPI(self.policy)
        stale_api.workflow_lookup_id = 999999
        stale_api.watchdog_runs.append(copy.deepcopy(self.fixture))
        entries, error = publish_policy.list_validated_watchdog_runs(stale_api, self.policy)
        self.assertEqual(entries, [])
        self.assertIsNone(error)

        confirm_api = AfterDispatchRunsAPI(self.policy, [copy.deepcopy(variant)])
        confirm_api.workflow_lookup_id = 999999
        sleeps = []
        result = publish_policy.dispatch_and_confirm_watchdog(
            confirm_api,
            self.policy,
            self.descriptor(),
            sleep_fn=sleeps.append,
            max_attempts=2,
            allow_existing=False,
        )
        self.assertTrue(result["confirmed"])
        self.assertFalse(result["existing"])
        self.assertEqual(result["run_id"], BG5_RUN_ID)
        self.assertEqual(sleeps, [])
        self.assertEqual(len(confirm_api.workflow_dispatches), 1)

    def test_workflow_resolution_failures_fail_closed_everywhere(self):
        workflow_path = ".github/workflows/break-glass-watchdog.yml"
        base_response = {
            "id": WATCHDOG_WORKFLOW_ID,
            "path": workflow_path,
            "name": "Break-glass Watchdog",
            "state": "active",
        }

        def configure_response(response):
            def apply(api):
                api.workflow_lookup_response = copy.deepcopy(response)

            return apply

        modes = [
            (
                "api_error",
                lambda api: setattr(api, "workflow_lookup_failure", True),
                "workflow_unresolvable: PipelineError",
            ),
            (
                "non_dict",
                configure_response(["not", "a", "dict"]),
                "workflow_unresolvable: invalid_response",
            ),
            (
                "missing_id",
                configure_response({"path": workflow_path, "name": "Break-glass Watchdog", "state": "active"}),
                "workflow_unresolvable: invalid_id",
            ),
            (
                "invalid_id_zero",
                configure_response({**base_response, "id": 0}),
                "workflow_unresolvable: invalid_id",
            ),
            (
                "invalid_id_string",
                configure_response({**base_response, "id": "470627720"}),
                "workflow_unresolvable: invalid_id",
            ),
            (
                "invalid_id_bool",
                configure_response({**base_response, "id": True}),
                "workflow_unresolvable: invalid_id",
            ),
            (
                "path_mismatch",
                configure_response({**base_response, "path": ".github/workflows/other.yml"}),
                "workflow_unresolvable: path_mismatch",
            ),
        ]
        inputs = {
            "pr_number": BG5_PR,
            "head_sha": BG5_SHA,
            "expires_at": BG5_EXCEPTION["expires_at"],
            "watchdog_key": BG5_KEY,
            "chunk": 1,
        }
        for name, configure, expected_error in modes:
            with self.subTest(mode=name):
                api = FakeGitHubAPI(self.policy)
                configure(api)
                resolved, error = publish_policy.resolve_watchdog_workflow_id(api, self.policy)
                self.assertIsNone(resolved)
                self.assertEqual(error, expected_error)
                entries, list_error = publish_policy.list_validated_watchdog_runs(api, self.policy)
                self.assertEqual(entries, [])
                self.assertEqual(list_error, expected_error)

                dispatch_api = FakeGitHubAPI(self.policy)
                configure(dispatch_api)
                sleeps = []
                result = publish_policy.dispatch_and_confirm_watchdog(
                    dispatch_api,
                    self.policy,
                    self.descriptor(),
                    sleep_fn=sleeps.append,
                    max_attempts=2,
                )
                self.assertFalse(result["confirmed"])
                self.assertFalse(result["existing"])
                self.assertIsNone(result["run_id"])
                self.assertTrue(result["error"].startswith("workflow_unresolvable"))
                self.assertEqual(result["error"], expected_error)
                self.assertEqual(sleeps, [])
                self.assertEqual(dispatch_api.workflow_dispatches, [])
                self.assertFalse(
                    any(method == "POST" for method, _ in dispatch_api.calls)
                )

                dedupe_api = FakeGitHubAPI(self.policy)
                configure(dedupe_api)
                sleeps = []
                result = break_glass_watchdog.run_watch(
                    dedupe_api,
                    self.policy,
                    inputs,
                    now_fn=self.clock.now_fn,
                    sleep_fn=sleeps.append,
                    current_run_id=999999,
                )
                self.assertEqual(result["action"], "publish_failure")
                self.assertEqual(result["reason"], "duplicate_check_failed")
                self.assertEqual(result["sleep_seconds"], 0)
                self.assertEqual(sleeps, [2.0, 2.0])
                self.assertEqual(dedupe_api.statuses, [])
                self.assertEqual(dedupe_api.workflow_dispatches, [])

                supervise_api = FakeGitHubAPI(self.policy)
                configure(supervise_api)
                result = break_glass_watchdog.run_supervise(
                    supervise_api,
                    self.policy,
                    event_name="workflow_run",
                    event={"workflow_run": copy.deepcopy(self.fixture)},
                    now_fn=self.clock.now_fn,
                    sleep_fn=lambda _s: None,
                )
                self.assertEqual(result["action"], "error")
                self.assertEqual(result["reason"], expected_error)
                self.assertEqual(supervise_api.statuses, [])

                with tempfile.TemporaryDirectory() as tmp:
                    event_path = Path(tmp) / "event.json"
                    event_path.write_text(
                        json.dumps({"workflow_run": copy.deepcopy(self.fixture)}),
                        encoding="utf-8",
                    )
                    env = {
                        "GITHUB_EVENT_PATH": str(event_path),
                        "EVENT_NAME": "workflow_run",
                    }
                    stdout = io.StringIO()
                    with contextlib.redirect_stdout(stdout):
                        rc = break_glass_watchdog.main(
                            ["--mode", "supervise", "--security-dir", str(SECURITY_DIR)],
                            client=supervise_api,
                            now_fn=self.clock.now_fn,
                            sleep_fn=lambda _s: None,
                            env=env,
                        )
                self.assertEqual(rc, 1)
                payload = json.loads(stdout.getvalue())
                self.assertEqual(payload["action"], "error")
                self.assertEqual(payload["reason"], expected_error)
                self.assertEqual(supervise_api.statuses, [])


    def test_inventory_match_on_later_page_and_last_page(self):
        expected_identity = {
            "pr_number": BG5_PR,
            "head_sha": BG5_SHA,
            "watchdog_key": BG5_KEY,
            "chunk": 1,
        }
        for label, fixture_index, total in (
            ("later_page", 150, 200),
            ("last_page", 149, 150),
        ):
            with self.subTest(case=label):
                runs = self.inventory_with_fixture_at(fixture_index, total=total)
                api = FakeGitHubAPI(self.policy)
                api.watchdog_runs = copy.deepcopy(runs)
                entries, error = publish_policy.list_validated_watchdog_runs(api, self.policy)
                self.assertIsNone(error)
                self.assertEqual([entry["run"]["id"] for entry in entries], [BG5_RUN_ID])
                self.assertEqual(entries[0]["identity"], expected_identity)
                self.assertTrue(
                    any(
                        method == "GET" and "page=2" in path
                        for method, path in api.calls
                    )
                )
                self.assertFalse(
                    any(
                        method == "GET" and "page=3" in path
                        for method, path in api.calls
                    )
                )

                existing_api = FakeGitHubAPI(self.policy)
                existing_api.watchdog_runs = copy.deepcopy(runs)
                sleeps = []
                result = publish_policy.dispatch_and_confirm_watchdog(
                    existing_api,
                    self.policy,
                    self.descriptor(),
                    sleep_fn=sleeps.append,
                    max_attempts=2,
                )
                self.assertTrue(result["confirmed"])
                self.assertTrue(result["existing"])
                self.assertEqual(result["run_id"], BG5_RUN_ID)
                self.assertEqual(sleeps, [])
                self.assertEqual(existing_api.workflow_dispatches, [])
                self.assertFalse(any(method == "POST" for method, _ in existing_api.calls))

        _exception, inputs = self.seed_bg5()
        self.api.watchdog_runs = self.inventory_with_fixture_at(149, total=150)
        result = self.run_watch(inputs, current_run_id=BG5_RUN_ID + 1)
        self.assertEqual(result["action"], "duplicate")
        self.assertEqual(result["reason"], "duplicate")
        self.assertEqual(self.api.statuses, [])
        self.assertEqual(self.api.workflow_dispatches, [])

    def test_inventory_publisher_confirms_new_run_after_post_on_later_page(self):
        _exception, _inputs = self.seed_bg5()
        self.api.watchdog_runs = [
            self.make_filler_run(600000 + index) for index in range(150)
        ]
        sleeps = []
        result = publish_policy.dispatch_and_confirm_watchdog(
            self.api,
            self.policy,
            self.descriptor(),
            sleep_fn=sleeps.append,
            max_attempts=2,
        )
        self.assertTrue(result["confirmed"])
        self.assertFalse(result["existing"])
        self.assertEqual(result["run_id"], 9000)
        new_runs = [
            run for run in self.api.watchdog_runs if int(run["id"]) == result["run_id"]
        ]
        self.assertEqual(len(new_runs), 1)
        self.assertEqual(sleeps, [])
        self.assertEqual(len(self.api.workflow_dispatches), 1)

    def test_inventory_intermediate_page_error_fails_closed_everywhere(self):
        inputs = {
            "pr_number": BG5_PR,
            "head_sha": BG5_SHA,
            "expires_at": BG5_EXCEPTION["expires_at"],
            "watchdog_key": BG5_KEY,
            "chunk": 1,
        }
        filler = [self.make_filler_run(600000 + index) for index in range(150)]
        api = FakeGitHubAPI(self.policy)
        api.watchdog_runs = copy.deepcopy(filler)
        api.watchdog_page_failures[(2, "created=")] = common.PipelineError("simulated page 2 failure")
        entries, error = publish_policy.list_validated_watchdog_runs(api, self.policy)
        self.assertEqual(entries, [])
        self.assertEqual(error, "runs_unreadable: simulated page 2 failure")
        self.assertTrue(any("page=2" in path for method, path in api.calls if method == "GET"))
        window_calls = self._window_query_calls(api)
        self.assertEqual(
            [(call["page"], call["attempt"]) for call in window_calls],
            [(1, 1), (2, 1)],
        )
        with self.assertRaises(common.PipelineError) as ctx:
            publish_policy.list_watchdog_runs(api, self.policy)
        self.assertEqual(str(ctx.exception), "simulated page 2 failure")
        self.assertNotIsInstance(ctx.exception, publish_policy.InventoryQueryInconsistent)
        with self.assertRaises(common.PipelineError) as ctx:
            publish_policy.list_watchdog_runs(api, self.policy, raise_errors=True)
        self.assertEqual(str(ctx.exception), "simulated page 2 failure")

        dedupe_api = FakeGitHubAPI(self.policy)
        dedupe_api.watchdog_runs = copy.deepcopy(filler)
        dedupe_api.watchdog_page_failures[(2, "created=")] = common.PipelineError("simulated page 2 failure")
        sleeps = []
        result = break_glass_watchdog.run_watch(
            dedupe_api,
            self.policy,
            inputs,
            now_fn=self.clock.now_fn,
            sleep_fn=sleeps.append,
            current_run_id=BG5_RUN_ID + 1,
        )
        self.assertEqual(result["action"], "publish_failure")
        self.assertEqual(result["reason"], "duplicate_check_failed")
        self.assertEqual(result["sleep_seconds"], 0)
        self.assertNotIn("next_chunk", result)
        self.assertEqual(sleeps, [2.0, 2.0])
        self.assertEqual(dedupe_api.statuses, [])
        self.assertEqual(dedupe_api.workflow_dispatches, [])

        snapshot_api = FakeGitHubAPI(self.policy)
        snapshot_api.watchdog_runs = copy.deepcopy(filler)
        snapshot_api.watchdog_page_failures[(2, "created=")] = common.PipelineError("simulated page 2 failure")
        sleeps = []
        snapshot = publish_policy.dispatch_and_confirm_watchdog(
            snapshot_api,
            self.policy,
            self.descriptor(),
            sleep_fn=sleeps.append,
            max_attempts=2,
            allow_existing=False,
        )
        self.assertFalse(snapshot["confirmed"])
        self.assertFalse(snapshot["existing"])
        self.assertIsNone(snapshot["run_id"])
        self.assertEqual(
            snapshot["error"],
            "existing_snapshot_failed: runs_unreadable: simulated page 2 failure",
        )
        self.assertEqual(sleeps, [])
        self.assertEqual(snapshot_api.workflow_dispatches, [])
        self.assertFalse(any(method == "POST" for method, _ in snapshot_api.calls))

    def test_inventory_malformed_page_response_fails_closed_everywhere(self):
        inputs = {
            "pr_number": BG5_PR,
            "head_sha": BG5_SHA,
            "expires_at": BG5_EXCEPTION["expires_at"],
            "watchdog_key": BG5_KEY,
            "chunk": 1,
        }
        filler = [self.make_filler_run(600000 + index) for index in range(150)]
        response_variants = [
            ("missing_workflow_runs", {}),
            ("non_dict", "not-a-dict"),
        ]
        for name, response in response_variants:
            with self.subTest(variant=name):
                api = FakeGitHubAPI(self.policy)
                api.watchdog_runs = copy.deepcopy(filler)
                api.watchdog_page_responses[2] = copy.deepcopy(response)
                entries, error = publish_policy.list_validated_watchdog_runs(api, self.policy)
                self.assertEqual(entries, [])
                self.assertEqual(
                    error, "runs_unreadable: invalid watchdog runs response on page 2"
                )
                with self.assertRaises(common.PipelineError) as ctx:
                    publish_policy.list_watchdog_runs(api, self.policy)
                self.assertEqual(
                    str(ctx.exception), "invalid watchdog runs response on page 2"
                )
                with self.assertRaises(common.PipelineError) as ctx:
                    publish_policy.list_watchdog_runs(api, self.policy, raise_errors=True)
                self.assertEqual(
                    str(ctx.exception), "invalid watchdog runs response on page 2"
                )

                dedupe_api = FakeGitHubAPI(self.policy)
                dedupe_api.watchdog_runs = copy.deepcopy(filler)
                dedupe_api.watchdog_page_responses[2] = copy.deepcopy(response)
                sleeps = []
                result = break_glass_watchdog.run_watch(
                    dedupe_api,
                    self.policy,
                    inputs,
                    now_fn=self.clock.now_fn,
                    sleep_fn=sleeps.append,
                    current_run_id=BG5_RUN_ID + 1,
                )
                self.assertEqual(result["action"], "publish_failure")
                self.assertEqual(result["reason"], "duplicate_check_failed")
                self.assertEqual(result["sleep_seconds"], 0)
                self.assertNotIn("next_chunk", result)
                self.assertEqual(sleeps, [2.0, 2.0])
                self.assertEqual(dedupe_api.statuses, [])
                self.assertEqual(dedupe_api.workflow_dispatches, [])

                snapshot_api = FakeGitHubAPI(self.policy)
                snapshot_api.watchdog_runs = copy.deepcopy(filler)
                snapshot_api.watchdog_page_responses[2] = copy.deepcopy(response)
                sleeps = []
                snapshot = publish_policy.dispatch_and_confirm_watchdog(
                    snapshot_api,
                    self.policy,
                    self.descriptor(),
                    sleep_fn=sleeps.append,
                    max_attempts=2,
                    allow_existing=False,
                )
                self.assertFalse(snapshot["confirmed"])
                self.assertFalse(snapshot["existing"])
                self.assertIsNone(snapshot["run_id"])
                self.assertEqual(
                    snapshot["error"],
                    "existing_snapshot_failed: runs_unreadable: invalid watchdog runs response on page 2",
                )
                self.assertEqual(sleeps, [])
                self.assertEqual(snapshot_api.workflow_dispatches, [])
                self.assertFalse(any(method == "POST" for method, _ in snapshot_api.calls))

    def test_inventory_page_limit_exceeded_fails_closed_everywhere(self):
        policy = copy.deepcopy(self.policy)
        policy["break_glass"]["watchdog"]["inventory_max_pages"] = 2
        policy["break_glass"]["watchdog"]["inventory_max_results"] = 1000
        runs = [self.make_filler_run(600000 + index) for index in range(201)]
        inputs = {
            "pr_number": BG5_PR,
            "head_sha": BG5_SHA,
            "expires_at": BG5_EXCEPTION["expires_at"],
            "watchdog_key": BG5_KEY,
            "chunk": 1,
        }
        api = FakeGitHubAPI(policy)
        api.watchdog_runs = copy.deepcopy(runs)
        entries, error = publish_policy.list_validated_watchdog_runs(api, policy)
        self.assertEqual(entries, [])
        self.assertEqual(
            error,
            "runs_unreadable: watchdog runs inventory page limit exceeded (2 pages)",
        )
        with self.assertRaises(common.PipelineError) as ctx:
            publish_policy.list_watchdog_runs(api, policy, raise_errors=True)
        self.assertEqual(
            str(ctx.exception), "watchdog runs inventory page limit exceeded (2 pages)"
        )
        with self.assertRaises(common.PipelineError) as ctx:
            publish_policy.list_watchdog_runs(api, policy)
        self.assertEqual(
            str(ctx.exception), "watchdog runs inventory page limit exceeded (2 pages)"
        )

        dedupe_api = FakeGitHubAPI(policy)
        dedupe_api.watchdog_runs = copy.deepcopy(runs)
        sleeps = []
        result = break_glass_watchdog.run_watch(
            dedupe_api,
            policy,
            inputs,
            now_fn=self.clock.now_fn,
            sleep_fn=sleeps.append,
            current_run_id=BG5_RUN_ID + 1,
        )
        self.assertEqual(result["action"], "publish_failure")
        self.assertEqual(result["reason"], "duplicate_check_failed")
        self.assertEqual(result["sleep_seconds"], 0)
        self.assertNotIn("next_chunk", result)
        self.assertEqual(sleeps, [2.0, 2.0])
        self.assertEqual(dedupe_api.statuses, [])
        self.assertEqual(dedupe_api.workflow_dispatches, [])

        snapshot_api = FakeGitHubAPI(policy)
        snapshot_api.watchdog_runs = copy.deepcopy(runs)
        sleeps = []
        snapshot = publish_policy.dispatch_and_confirm_watchdog(
            snapshot_api,
            policy,
            self.descriptor(),
            sleep_fn=sleeps.append,
            max_attempts=2,
            allow_existing=False,
        )
        self.assertFalse(snapshot["confirmed"])
        self.assertFalse(snapshot["existing"])
        self.assertIsNone(snapshot["run_id"])
        self.assertEqual(
            snapshot["error"],
            "existing_snapshot_failed: runs_unreadable: watchdog runs inventory page limit exceeded (2 pages)",
        )
        self.assertEqual(sleeps, [])
        self.assertEqual(snapshot_api.workflow_dispatches, [])
        self.assertFalse(any(method == "POST" for method, _ in snapshot_api.calls))

    def test_inventory_window_excludes_old_terminal_runs_and_keeps_active_runs(self):
        self.assertEqual(publish_policy.watchdog_inventory_window_hours(self.policy), 53.5)
        explicit_now = common.parse_iso("2026-12-27T20:00:00Z")
        self.assertEqual(
            publish_policy.watchdog_inventory_window_start(self.policy, explicit_now),
            explicit_now - timedelta(hours=53.5),
        )
        old_terminal_created = self.iso_from(explicit_now - timedelta(days=4))
        inside_created = self.iso_from(explicit_now - timedelta(hours=1))
        old_active_created = self.iso_from(explicit_now - timedelta(days=10))

        old_terminal = self.make_valid_fixture_run(
            run_id=BG5_RUN_ID, created_at=old_terminal_created
        )
        old_terminal["status"] = "completed"
        old_terminal["conclusion"] = "failure"
        inside = self.make_valid_fixture_run(
            run_id=BG5_RUN_ID + 1, created_at=inside_created
        )
        inside["status"] = "completed"
        inside["conclusion"] = "success"
        old_active = self.make_valid_fixture_run(
            run_id=BG5_RUN_ID + 2, created_at=old_active_created
        )
        old_active["status"] = "in_progress"
        old_active["conclusion"] = None

        api = FakeGitHubAPI(self.policy)
        api.watchdog_runs = [copy.deepcopy(old_terminal)]
        self.assertEqual(
            publish_policy.list_watchdog_runs(
                api, self.policy, now=explicit_now, raise_errors=True
            ),
            [],
        )
        api.watchdog_runs = [copy.deepcopy(old_terminal), copy.deepcopy(inside)]
        runs = publish_policy.list_watchdog_runs(
            api, self.policy, now=explicit_now, raise_errors=True
        )
        self.assertEqual([int(run["id"]) for run in runs], [BG5_RUN_ID + 1])
        api.watchdog_runs = [copy.deepcopy(old_active)]
        runs = publish_policy.list_watchdog_runs(
            api, self.policy, now=explicit_now, raise_errors=True
        )
        self.assertEqual([int(run["id"]) for run in runs], [BG5_RUN_ID + 2])

        real_now = common.utcnow()
        old_real_created = self.iso_from(real_now - timedelta(days=4))
        inside_real_created = self.iso_from(real_now - timedelta(hours=1))
        old_active_real_created = self.iso_from(real_now - timedelta(days=10))
        old_real = self.make_valid_fixture_run(
            run_id=BG5_RUN_ID, created_at=old_real_created
        )
        old_real["status"] = "completed"
        old_real["conclusion"] = "failure"
        inside_real = self.make_valid_fixture_run(
            run_id=BG5_RUN_ID + 1, created_at=inside_real_created
        )
        inside_real["status"] = "completed"
        inside_real["conclusion"] = "success"
        old_active_real = self.make_valid_fixture_run(
            run_id=BG5_RUN_ID + 2, created_at=old_active_real_created
        )
        old_active_real["status"] = "in_progress"
        old_active_real["conclusion"] = None

        validated_api = FakeGitHubAPI(self.policy)
        validated_api.watchdog_runs = [copy.deepcopy(old_real)]
        entries, error = publish_policy.list_validated_watchdog_runs(
            validated_api, self.policy
        )
        self.assertEqual(entries, [])
        self.assertIsNone(error)
        validated_api.watchdog_runs = [
            copy.deepcopy(old_real),
            copy.deepcopy(inside_real),
        ]
        entries, error = publish_policy.list_validated_watchdog_runs(
            validated_api, self.policy
        )
        self.assertIsNone(error)
        self.assertEqual([entry["run"]["id"] for entry in entries], [BG5_RUN_ID + 1])
        validated_api.watchdog_runs = [copy.deepcopy(old_active_real)]
        entries, error = publish_policy.list_validated_watchdog_runs(
            validated_api, self.policy
        )
        self.assertIsNone(error)
        self.assertEqual([entry["run"]["id"] for entry in entries], [BG5_RUN_ID + 2])

        old_success_real = self.make_valid_fixture_run(
            run_id=BG5_RUN_ID, created_at=old_real_created
        )
        old_success_real["status"] = "completed"
        old_success_real["conclusion"] = "success"
        inside_success_real = self.make_valid_fixture_run(
            run_id=BG5_RUN_ID, created_at=inside_real_created
        )
        inside_success_real["status"] = "completed"
        inside_success_real["conclusion"] = "success"

        lookup_api = FakeGitHubAPI(self.policy)
        lookup_api.watchdog_runs = [copy.deepcopy(old_success_real)]
        entries, error = publish_policy.list_validated_watchdog_runs(
            lookup_api, self.policy
        )
        self.assertEqual(entries, [])
        self.assertIsNone(error)
        lookup_api.watchdog_runs = [copy.deepcopy(inside_success_real)]
        entries, error = publish_policy.list_validated_watchdog_runs(
            lookup_api, self.policy
        )
        self.assertIsNone(error)
        self.assertEqual([entry["run"]["id"] for entry in entries], [BG5_RUN_ID])
        lookup_api.watchdog_runs = [copy.deepcopy(old_success_real)]
        found, lookup_error = publish_policy.find_handled_watchdog_run(
            lookup_api,
            self.policy,
            BG5_PR,
            BG5_SHA,
            BG5_KEY,
            1,
            workflow_id=WATCHDOG_WORKFLOW_ID,
        )
        self.assertIsNone(found)
        self.assertIsNone(lookup_error)
        lookup_api.watchdog_runs = [copy.deepcopy(inside_success_real)]
        found, lookup_error = publish_policy.find_handled_watchdog_run(
            lookup_api,
            self.policy,
            BG5_PR,
            BG5_SHA,
            BG5_KEY,
            1,
            workflow_id=WATCHDOG_WORKFLOW_ID,
        )
        self.assertIsNotNone(found)
        self.assertEqual(found["id"], BG5_RUN_ID)
        self.assertIsNone(lookup_error)

        _exception, inputs = self.seed_bg5()
        self.api.watchdog_runs = [copy.deepcopy(old_success_real)]
        result = self.run_watch(inputs, current_run_id=BG5_RUN_ID + 1)
        self.assertEqual(result["action"], "chain")
        self.assertEqual(result["next_chunk"], 2)
        self.assertEqual(self.api.statuses, [])
        self.assertEqual(self.api.workflow_dispatches, [])
        self.api.watchdog_runs = [copy.deepcopy(inside_success_real)]
        result = self.run_watch(inputs, current_run_id=BG5_RUN_ID + 1)
        self.assertEqual(result["action"], "duplicate")
        self.assertEqual(result["reason"], "duplicate")
        self.assertEqual(self.api.statuses, [])
        self.assertEqual(self.api.workflow_dispatches, [])

    def test_inventory_duplicate_run_id_across_pages_fails_closed_without_partial(self):
        runs = [self.make_filler_run(700100 + index) for index in range(150)]
        duplicate_id = int(runs[10]["id"])
        runs[120] = copy.deepcopy(runs[10])
        api = FakeGitHubAPI(self.policy)
        api.watchdog_runs = copy.deepcopy(runs)

        message = f"watchdog runs inventory duplicate run id {duplicate_id} on page 2"
        with self.assertRaises(common.PipelineError) as ctx:
            publish_policy.list_watchdog_runs(api, self.policy)
        self.assertEqual(str(ctx.exception), message)
        window_calls = [
            call
            for call in api.watchdog_query_calls
            if "created" in call["filters"]
        ]
        self.assertEqual(
            [(call["page"], call["attempt"]) for call in window_calls],
            [(1, 1), (2, 1), (1, 2), (2, 2)],
        )
        entries, error = publish_policy.list_validated_watchdog_runs(api, self.policy)
        self.assertEqual(entries, [])
        self.assertEqual(error, f"runs_unreadable: {message}")

    def test_inventory_distinct_runs_across_pages_returned_once(self):
        runs = [self.make_filler_run(700100 + index) for index in range(149)]
        runs.insert(130, self.make_valid_fixture_run())
        api = FakeGitHubAPI(self.policy)
        api.watchdog_runs = copy.deepcopy(runs)

        result = publish_policy.list_watchdog_runs(api, self.policy, raise_errors=True)
        ids = [int(run["id"]) for run in result]
        self.assertEqual(len(ids), 150)
        self.assertEqual(len(set(ids)), 150)
        self.assertEqual(ids.count(BG5_RUN_ID), 1)
        entries, error = publish_policy.list_validated_watchdog_runs(api, self.policy)
        self.assertIsNone(error)
        self.assertEqual([entry["run"]["id"] for entry in entries], [BG5_RUN_ID])

    def test_inventory_large_old_history_uses_bounded_queries_without_blocking(self):
        api = FakeGitHubAPI(self.policy)
        old_created = self.iso_from(common.utcnow() - timedelta(days=4))
        old_runs = [
            self.make_filler_run(600000 + index, created_at=old_created)
            for index in range(1499)
        ]
        old_same_identity = self.make_valid_fixture_run(
            run_id=BG5_RUN_ID + 100, created_at=old_created
        )
        old_same_identity["status"] = "completed"
        old_same_identity["conclusion"] = "success"
        old_runs.append(old_same_identity)
        fixture = self.make_valid_fixture_run()
        api.watchdog_runs = old_runs + [fixture]

        entries, error = publish_policy.list_validated_watchdog_runs(api, self.policy)
        self.assertIsNone(error)
        self.assertEqual([entry["run"]["id"] for entry in entries], [BG5_RUN_ID])
        runs = publish_policy.list_watchdog_runs(api, self.policy)
        self.assertEqual([int(run["id"]) for run in runs], [BG5_RUN_ID])
        query_calls = [
            (method, path)
            for method, path in api.calls
            if method == "GET"
            and "/actions/workflows/break-glass-watchdog.yml/runs" in path
        ]
        self.assertEqual(len(query_calls), 12)
        self.assertTrue(all("page=1" in path for _, path in query_calls))
        self.assertFalse(any("page=2" in path for _, path in query_calls))

        sleeps = []
        result = publish_policy.dispatch_and_confirm_watchdog(
            api, self.policy, self.descriptor(), sleep_fn=sleeps.append, max_attempts=2
        )
        self.assertTrue(result["confirmed"])
        self.assertTrue(result["existing"])
        self.assertEqual(result["run_id"], BG5_RUN_ID)
        self.assertEqual(sleeps, [])
        self.assertEqual(api.workflow_dispatches, [])
        self.assertFalse(
            any(method == "POST" and path.endswith("/dispatches") for method, path in api.calls)
        )

        inputs = self.descriptor()
        sleeps = []
        dedupe = break_glass_watchdog.run_watch(
            api,
            self.policy,
            inputs,
            now_fn=self.clock.now_fn,
            sleep_fn=sleeps.append,
            current_run_id=BG5_RUN_ID + 1,
        )
        self.assertEqual(dedupe["action"], "duplicate")
        self.assertEqual(dedupe["reason"], "duplicate")
        self.assertEqual(sleeps, [])
        self.assertEqual(api.statuses, [])

    def test_inventory_queries_include_window_and_active_status_filters_without_action_required(self):
        api = FakeGitHubAPI(self.policy)
        explicit_now = common.parse_iso("2026-12-27T20:00:00Z")
        runs = publish_policy.list_watchdog_runs(api, self.policy, now=explicit_now)
        self.assertEqual(runs, [])
        query_paths = [
            path
            for method, path in api.calls
            if method == "GET" and "/actions/workflows/break-glass-watchdog.yml/runs" in path
        ]
        self.assertEqual(len(query_paths), 6)
        parsed_queries = [parse_qs(urlparse(path).query) for path in query_paths]
        for query in parsed_queries:
            self.assertEqual(query.get("event"), ["workflow_dispatch"])
            self.assertEqual(query.get("per_page"), ["100"])
            self.assertEqual(query.get("page"), ["1"])
        window_queries = [query for query in parsed_queries if "status" not in query]
        self.assertEqual(len(window_queries), 1)
        expected_start = self.iso_from(
            explicit_now
            - timedelta(hours=publish_policy.watchdog_inventory_window_hours(self.policy))
        )
        self.assertEqual(window_queries[0].get("created"), [f">={expected_start}"])
        status_queries = [query["status"][0] for query in parsed_queries if "status" in query]
        self.assertEqual(sorted(status_queries), sorted(publish_policy.ACTIVE_WATCHDOG_STATUSES))
        self.assertEqual(
            sorted(status_queries),
            sorted({"queued", "in_progress", "waiting", "pending", "requested"}),
        )
        self.assertFalse(
            any("action_required" in query.get("status", []) for query in parsed_queries)
        )

    def test_inventory_total_count_over_limit_fails_closed_everywhere(self):
        for total_count in (201, 1001):
            with self.subTest(total_count=total_count):
                self.api = FakeGitHubAPI(self.policy)
                self.clock = FakeClock(self.start_now)
                _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
                self.api.watchdog_total_count_override = total_count
                message = (
                    f"watchdog runs inventory truncated: total_count {total_count} exceeds 200"
                )
                with self.assertRaises(common.PipelineError) as ctx:
                    publish_policy.list_watchdog_runs(self.api, self.policy)
                self.assertEqual(str(ctx.exception), message)
                with self.assertRaises(common.PipelineError) as ctx:
                    publish_policy.list_watchdog_runs(self.api, self.policy, raise_errors=True)
                self.assertEqual(str(ctx.exception), message)
                entries, error = publish_policy.list_validated_watchdog_runs(self.api, self.policy)
                self.assertEqual(entries, [])
                self.assertEqual(error, f"runs_unreadable: {message}")
                sleeps = []
                result = break_glass_watchdog.run_watch(
                    self.api,
                    self.policy,
                    inputs,
                    now_fn=self.clock.now_fn,
                    sleep_fn=sleeps.append,
                    current_run_id=BG5_RUN_ID + 1,
                )
                self.assertEqual(result["action"], "publish_failure")
                self.assertEqual(result["reason"], "duplicate_check_failed")
                self.assertEqual(result["sleep_seconds"], 0)
                self.assertNotIn("next_chunk", result)
                self.assertEqual(sleeps, [2.0, 2.0])
                self.assertEqual(self.api.statuses, [])
                self.assertEqual(self.api.workflow_dispatches, [])

                descriptor = {
                    key: inputs[key]
                    for key in ("pr_number", "head_sha", "expires_at", "watchdog_key", "chunk")
                }
                sleeps = []
                dispatch = publish_policy.dispatch_and_confirm_watchdog(
                    self.api,
                    self.policy,
                    descriptor,
                    sleep_fn=sleeps.append,
                    max_attempts=2,
                    allow_existing=False,
                )
                self.assertFalse(dispatch["confirmed"])
                self.assertIsNone(dispatch["run_id"])
                self.assertEqual(
                    dispatch["error"],
                    f"existing_snapshot_failed: runs_unreadable: {message}",
                )
                self.assertEqual(sleeps, [])
                self.assertEqual(self.api.workflow_dispatches, [])
                self.assertFalse(
                    any(method == "POST" and path.endswith("/dispatches") for method, path in self.api.calls)
                )

    def test_inventory_status_query_failure_fails_closed_without_confirming_or_dispatch(self):
        api = FakeGitHubAPI(self.policy)
        api.watchdog_query_failures["status=waiting"] = common.PipelineError(
            "simulated status query failure"
        )
        entries, error = publish_policy.list_validated_watchdog_runs(api, self.policy)
        self.assertEqual(entries, [])
        self.assertEqual(error, "runs_unreadable: simulated status query failure")
        waiting_calls = [
            call
            for call in api.watchdog_query_calls
            if call["filters"].get("status") == "waiting"
        ]
        self.assertEqual(len(waiting_calls), 1)
        sleeps = []
        snapshot = publish_policy.dispatch_and_confirm_watchdog(
            api,
            self.policy,
            self.descriptor(),
            sleep_fn=sleeps.append,
            max_attempts=2,
            allow_existing=False,
        )
        self.assertFalse(snapshot["confirmed"])
        self.assertIn("existing_snapshot_failed", snapshot["error"])
        self.assertIn("simulated status query failure", snapshot["error"])
        self.assertEqual(sleeps, [])
        self.assertEqual(api.workflow_dispatches, [])
        self.assertFalse(any(method == "POST" for method, _ in api.calls))

    def test_inventory_total_count_mismatch_raises_explicit_error(self):
        api = FakeGitHubAPI(self.policy)
        api.watchdog_runs = [
            self.make_filler_run(600000 + index) for index in range(100)
        ]
        api.watchdog_total_count_override = 150
        with self.assertRaises(common.PipelineError) as ctx:
            publish_policy.list_watchdog_runs(api, self.policy)
        self.assertIn("count mismatch", str(ctx.exception))
        self.assertIn("expected 150, got 100", str(ctx.exception))
        entries, error = publish_policy.list_validated_watchdog_runs(api, self.policy)
        self.assertEqual(entries, [])
        self.assertIsNotNone(error)
        self.assertIn("count mismatch", error)

    def test_inventory_active_run_older_than_window_found_by_status_query_and_included(self):
        api = RecordingWatchdogRunsAPI(self.policy)
        old_created = self.iso_from(common.utcnow() - timedelta(days=10))
        old_active = self.make_valid_fixture_run(run_id=BG5_RUN_ID, created_at=old_created)
        old_active["status"] = "in_progress"
        old_active["conclusion"] = None
        old_completed = self.make_filler_run(600000, created_at=old_created)
        api.watchdog_runs = [copy.deepcopy(old_completed), copy.deepcopy(old_active)]
        runs = publish_policy.list_watchdog_runs(api, self.policy)
        self.assertEqual([int(run["id"]) for run in runs], [BG5_RUN_ID])
        window_entries = [
            ids
            for path, ids in api.watchdog_run_queries
            if "created=" in path and "status=" not in path
        ]
        self.assertTrue(window_entries)
        self.assertTrue(all(BG5_RUN_ID not in ids for ids in window_entries))
        status_entries = [
            ids
            for path, ids in api.watchdog_run_queries
            if "status=in_progress" in path
        ]
        self.assertTrue(status_entries)
        self.assertTrue(any(BG5_RUN_ID in ids for ids in status_entries))
        entries, error = publish_policy.list_validated_watchdog_runs(api, self.policy)
        self.assertIsNone(error)
        self.assertEqual([entry["run"]["id"] for entry in entries], [BG5_RUN_ID])
        self.assertEqual(
            entries[0]["identity"],
            {"pr_number": BG5_PR, "head_sha": BG5_SHA, "watchdog_key": BG5_KEY, "chunk": 1},
        )
        sleeps = []
        result = publish_policy.dispatch_and_confirm_watchdog(
            api, self.policy, self.descriptor(), sleep_fn=sleeps.append, max_attempts=2
        )
        self.assertTrue(result["confirmed"])
        self.assertTrue(result["existing"])
        self.assertEqual(result["run_id"], BG5_RUN_ID)
        self.assertEqual(sleeps, [])
        self.assertEqual(api.workflow_dispatches, [])
        self.assertFalse(any(method == "POST" for method, _ in api.calls))
        sleeps = []
        dedupe = break_glass_watchdog.run_watch(
            api,
            self.policy,
            self.descriptor(),
            now_fn=self.clock.now_fn,
            sleep_fn=sleeps.append,
            current_run_id=BG5_RUN_ID + 1,
        )
        self.assertEqual(dedupe["action"], "duplicate")
        self.assertEqual(dedupe["reason"], "duplicate")
        self.assertEqual(sleeps, [])
        self.assertEqual(api.statuses, [])

    def test_inventory_same_active_run_in_window_and_status_query_returned_once(self):
        api = RecordingWatchdogRunsAPI(self.policy)
        fixture = self.make_valid_fixture_run()
        fixture["status"] = "in_progress"
        fixture["conclusion"] = None
        api.watchdog_runs = [copy.deepcopy(fixture)]
        runs = publish_policy.list_watchdog_runs(api, self.policy)
        self.assertEqual([int(run["id"]) for run in runs], [BG5_RUN_ID])
        window_entries = [
            ids
            for path, ids in api.watchdog_run_queries
            if "created=" in path and "status=" not in path
        ]
        status_entries = [
            ids
            for path, ids in api.watchdog_run_queries
            if "status=in_progress" in path
        ]
        self.assertTrue(any(BG5_RUN_ID in ids for ids in window_entries))
        self.assertTrue(any(BG5_RUN_ID in ids for ids in status_entries))
        self.assertEqual(len(runs), 1)

    def _window_query_calls(self, api: FakeGitHubAPI) -> list[dict]:
        return [
            call
            for call in api.watchdog_query_calls
            if "created" in call["filters"] and "status" not in call["filters"]
        ]

    def test_inventory_total_count_changes_between_pages_restarts_then_succeeds(self):
        runs = [self.make_valid_fixture_run()] + [
            self.make_filler_run(650000 + index) for index in range(149)
        ]
        original_ids = [int(run["id"]) for run in runs]
        api = FakeGitHubAPI(self.policy)
        api.watchdog_runs = copy.deepcopy(runs)

        def total_count_hook(context):
            if (
                "created" in context["filters"]
                and context["page"] == 2
                and context["attempt"] == 1
            ):
                return 149
            return None

        api.watchdog_total_count_hook = total_count_hook
        entries, error = publish_policy.list_validated_watchdog_runs(api, self.policy)
        self.assertIsNone(error)
        self.assertEqual([entry["run"]["id"] for entry in entries], [BG5_RUN_ID])
        window_calls = self._window_query_calls(api)
        self.assertEqual(
            [(call["page"], call["attempt"]) for call in window_calls[:4]],
            [(1, 1), (2, 1), (1, 2), (2, 2)],
        )
        self.assertEqual(
            [call["total_count"] for call in window_calls[:4]],
            [150, 149, 150, 150],
        )
        full = publish_policy.list_watchdog_runs(api, self.policy, raise_errors=True)
        ids = [int(run["id"]) for run in full]
        self.assertEqual(len(ids), 150)
        self.assertEqual(len(set(ids)), 150)
        self.assertEqual(set(ids), set(original_ids))
        self.assertIn(BG5_RUN_ID, ids)

    def test_inventory_retry_stabilizes_after_first_attempt_duplicate(self):
        runs = [self.make_filler_run(650000 + index) for index in range(119)] + [
            self.make_valid_fixture_run()
        ] + [self.make_filler_run(650200 + index) for index in range(30)]
        original_ids = [int(run["id"]) for run in runs]
        page1_last = copy.deepcopy(runs[99])
        api = FakeGitHubAPI(self.policy)
        api.watchdog_runs = copy.deepcopy(runs)

        def transform(context, batch):
            if (
                "created" in context["filters"]
                and context["page"] == 2
                and context["attempt"] == 1
            ):
                return batch + [copy.deepcopy(page1_last)]
            return batch

        api.watchdog_page_transform = transform
        entries, error = publish_policy.list_validated_watchdog_runs(api, self.policy)
        self.assertIsNone(error)
        self.assertEqual([entry["run"]["id"] for entry in entries], [BG5_RUN_ID])
        window_calls = self._window_query_calls(api)
        self.assertEqual(
            [(call["page"], call["attempt"]) for call in window_calls[:4]],
            [(1, 1), (2, 1), (1, 2), (2, 2)],
        )
        first_page2 = window_calls[1]
        self.assertEqual(first_page2["returned_ids"].count(int(page1_last["id"])), 1)
        self.assertIn(int(page1_last["id"]), window_calls[0]["returned_ids"])
        self.assertEqual(len(window_calls[3]["returned_ids"]), 50)
        full = publish_policy.list_watchdog_runs(api, self.policy, raise_errors=True)
        ids = [int(run["id"]) for run in full]
        self.assertEqual(len(ids), 150)
        self.assertEqual(len(set(ids)), 150)
        self.assertEqual(set(ids), set(original_ids))

    def test_inventory_insertion_shift_detected_restarted_and_stable_inventory_returned(self):
        with self.subTest(case="same_total_count_duplicate"):
            runs = [self.make_valid_fixture_run()] + [
                self.make_filler_run(650000 + index) for index in range(149)
            ]
            duplicate_id = int(runs[99]["id"])
            removed_id = int(runs[-1]["id"])
            api = FakeGitHubAPI(self.policy)
            api.watchdog_runs = copy.deepcopy(runs)
            inserted = self.make_filler_run(699999)

            def shift_same_total(context):
                if (
                    "created" in context["filters"]
                    and context["page"] == 2
                    and context["attempt"] == 1
                ):
                    api.watchdog_runs.insert(0, copy.deepcopy(inserted))
                    api.watchdog_runs.pop()

            api.watchdog_before_runs_page = shift_same_total
            entries, error = publish_policy.list_validated_watchdog_runs(api, self.policy)
            self.assertIsNone(error)
            self.assertEqual([entry["run"]["id"] for entry in entries], [BG5_RUN_ID])
            window_calls = self._window_query_calls(api)
            self.assertEqual(
                [(call["page"], call["attempt"]) for call in window_calls[:4]],
                [(1, 1), (2, 1), (1, 2), (2, 2)],
            )
            self.assertIn(duplicate_id, window_calls[0]["returned_ids"])
            self.assertEqual(window_calls[1]["returned_ids"][0], duplicate_id)
            full = publish_policy.list_watchdog_runs(api, self.policy, raise_errors=True)
            ids = [int(run["id"]) for run in full]
            expected_ids = [int(run["id"]) for run in api.watchdog_runs]
            self.assertEqual(ids, expected_ids)
            self.assertEqual(len(ids), 150)
            self.assertEqual(len(set(ids)), 150)
            self.assertIn(699999, ids)
            self.assertNotIn(removed_id, ids)

        with self.subTest(case="changed_total_count"):
            runs = [self.make_valid_fixture_run()] + [
                self.make_filler_run(650000 + index) for index in range(149)
            ]
            original_ids = [int(run["id"]) for run in runs]
            api = FakeGitHubAPI(self.policy)
            api.watchdog_runs = copy.deepcopy(runs)
            inserted = self.make_filler_run(699998)

            def shift_changed_total(context):
                if (
                    "created" in context["filters"]
                    and context["page"] == 2
                    and context["attempt"] == 1
                ):
                    api.watchdog_runs.insert(0, copy.deepcopy(inserted))

            api.watchdog_before_runs_page = shift_changed_total
            entries, error = publish_policy.list_validated_watchdog_runs(api, self.policy)
            self.assertIsNone(error)
            self.assertEqual([entry["run"]["id"] for entry in entries], [BG5_RUN_ID])
            window_calls = self._window_query_calls(api)
            self.assertEqual(
                [(call["page"], call["attempt"]) for call in window_calls[:4]],
                [(1, 1), (2, 1), (1, 2), (2, 2)],
            )
            self.assertEqual(
                [call["total_count"] for call in window_calls[:4]],
                [150, 151, 151, 151],
            )
            full = publish_policy.list_watchdog_runs(api, self.policy, raise_errors=True)
            ids = [int(run["id"]) for run in full]
            self.assertEqual(len(ids), 151)
            self.assertEqual(len(set(ids)), 151)
            self.assertEqual(set(ids), set(original_ids) | {699998})

        with self.subTest(case="persistent_shift_fails_closed"):
            runs = [self.make_valid_fixture_run()] + [
                self.make_filler_run(650000 + index) for index in range(149)
            ]

            def make_shift_api():
                api = FakeGitHubAPI(self.policy)
                api.watchdog_runs = copy.deepcopy(runs)

                def persistent_shift(context):
                    if "created" in context["filters"] and context["page"] == 2:
                        inserted = self.make_filler_run(699000 + int(context["attempt"]))
                        api.watchdog_runs.insert(0, inserted)
                        api.watchdog_runs.pop()

                api.watchdog_before_runs_page = persistent_shift
                return api

            api = make_shift_api()
            with self.assertRaises(common.PipelineError) as ctx:
                publish_policy.list_watchdog_runs(api, self.policy)
            message = str(ctx.exception)
            self.assertIn("watchdog runs inventory duplicate run id", message)
            self.assertIn("on page 2", message)
            entries, error = publish_policy.list_validated_watchdog_runs(api, self.policy)
            self.assertEqual(entries, [])
            self.assertTrue(
                error.startswith("runs_unreadable: watchdog runs inventory duplicate run id")
            )

            watch_api = make_shift_api()
            sleeps = []
            watched = break_glass_watchdog.run_watch(
                watch_api,
                self.policy,
                {
                    "pr_number": BG5_PR,
                    "head_sha": BG5_SHA,
                    "expires_at": BG5_EXCEPTION["expires_at"],
                    "watchdog_key": BG5_KEY,
                    "chunk": 1,
                },
                now_fn=self.clock.now_fn,
                sleep_fn=sleeps.append,
                current_run_id=BG5_RUN_ID + 1,
            )
            self.assertEqual(watched["action"], "publish_failure")
            self.assertEqual(watched["reason"], "duplicate_check_failed")
            self.assertEqual(sleeps, [2.0, 2.0])
            self.assertEqual(watch_api.statuses, [])

            snapshot_api = make_shift_api()
            sleeps = []
            snapshot = publish_policy.dispatch_and_confirm_watchdog(
                snapshot_api,
                self.policy,
                self.descriptor(),
                sleep_fn=sleeps.append,
                max_attempts=2,
                allow_existing=False,
            )
            self.assertFalse(snapshot["confirmed"])
            self.assertIsNone(snapshot["run_id"])
            self.assertTrue(snapshot["error"].startswith("existing_snapshot_failed"))
            self.assertIn("duplicate run id", snapshot["error"])
            self.assertEqual(snapshot_api.workflow_dispatches, [])
            self.assertFalse(any(method == "POST" for method, _ in snapshot_api.calls))

    def test_inventory_persistent_inconsistency_fails_closed_everywhere(self):
        runs = [self.make_valid_fixture_run()] + [
            self.make_filler_run(650000 + index) for index in range(149)
        ]
        expected_error = "watchdog runs inventory total_count changed on page 2: expected 150, got 149"

        def make_api():
            api = FakeGitHubAPI(self.policy)
            api.watchdog_runs = copy.deepcopy(runs)

            def total_count_hook(context):
                if "created" in context["filters"] and context["page"] == 2:
                    return 149
                return None

            api.watchdog_total_count_hook = total_count_hook
            return api

        api = make_api()
        with self.assertRaises(common.PipelineError) as ctx:
            publish_policy.list_watchdog_runs(api, self.policy)
        self.assertEqual(str(ctx.exception), expected_error)
        window_calls = self._window_query_calls(api)
        self.assertEqual(
            [(call["page"], call["attempt"]) for call in window_calls],
            [(1, 1), (2, 1), (1, 2), (2, 2)],
        )
        with self.assertRaises(common.PipelineError) as ctx:
            publish_policy.list_watchdog_runs(api, self.policy, raise_errors=True)
        self.assertEqual(str(ctx.exception), expected_error)
        entries, error = publish_policy.list_validated_watchdog_runs(api, self.policy)
        self.assertEqual(entries, [])
        self.assertEqual(error, f"runs_unreadable: {expected_error}")

        snapshot_api = make_api()
        sleeps = []
        snapshot = publish_policy.dispatch_and_confirm_watchdog(
            snapshot_api,
            self.policy,
            self.descriptor(),
            sleep_fn=sleeps.append,
            max_attempts=2,
            allow_existing=False,
        )
        self.assertFalse(snapshot["confirmed"])
        self.assertFalse(snapshot["existing"])
        self.assertIsNone(snapshot["run_id"])
        self.assertEqual(
            snapshot["error"],
            f"existing_snapshot_failed: runs_unreadable: {expected_error}",
        )
        self.assertEqual(sleeps, [])
        self.assertEqual(snapshot_api.workflow_dispatches, [])
        self.assertFalse(any(method == "POST" for method, _ in snapshot_api.calls))
        self.assertEqual(snapshot_api.statuses, [])

        lookup_api = make_api()
        sleeps = []
        lookup = publish_policy.dispatch_and_confirm_watchdog(
            lookup_api,
            self.policy,
            self.descriptor(),
            sleep_fn=sleeps.append,
            max_attempts=2,
        )
        self.assertFalse(lookup["confirmed"])
        self.assertFalse(lookup["existing"])
        self.assertIsNone(lookup["run_id"])
        self.assertEqual(
            lookup["error"],
            f"active_lookup_failed: runs_unreadable: {expected_error}",
        )
        self.assertEqual(sleeps, [2.0, 2.0])
        self.assertEqual(lookup_api.workflow_dispatches, [])
        self.assertFalse(any(method == "POST" for method, _ in lookup_api.calls))
        self.assertEqual(lookup_api.statuses, [])

        watch_api = make_api()
        sleeps = []
        watched = break_glass_watchdog.run_watch(
            watch_api,
            self.policy,
            {
                "pr_number": BG5_PR,
                "head_sha": BG5_SHA,
                "expires_at": BG5_EXCEPTION["expires_at"],
                "watchdog_key": BG5_KEY,
                "chunk": 1,
            },
            now_fn=self.clock.now_fn,
            sleep_fn=sleeps.append,
            current_run_id=BG5_RUN_ID + 1,
        )
        self.assertEqual(watched["action"], "publish_failure")
        self.assertEqual(watched["reason"], "duplicate_check_failed")
        self.assertEqual(watched["sleep_seconds"], 0)
        self.assertNotIn("next_chunk", watched)
        self.assertEqual(sleeps, [2.0, 2.0])
        self.assertEqual(watch_api.statuses, [])
        self.assertEqual(watch_api.workflow_dispatches, [])
        self.assertFalse(any(status["state"] == "success" for status in watch_api.statuses))

    def test_list_watchdog_runs_contract_empty_inventory_vs_explicit_errors(self):
        empty_api = FakeGitHubAPI(self.policy)
        self.assertEqual(publish_policy.list_watchdog_runs(empty_api, self.policy), [])
        self.assertEqual(
            publish_policy.list_watchdog_runs(empty_api, self.policy, raise_errors=True), []
        )
        self.assertEqual(
            publish_policy.list_validated_watchdog_runs(empty_api, self.policy), ([], None)
        )
        error_api = FakeGitHubAPI(self.policy)
        error_api.fail("GET", "break-glass-watchdog.yml/runs")
        for kwargs in ({}, {"raise_errors": True}):
            with self.subTest(kwargs=kwargs), self.assertRaises(common.PipelineError) as ctx:
                publish_policy.list_watchdog_runs(error_api, self.policy, **kwargs)
            self.assertEqual(
                str(ctx.exception), "simulated API failure: GET break-glass-watchdog.yml/runs"
            )
            self.assertNotIsInstance(ctx.exception, publish_policy.InventoryQueryInconsistent)
        runs_calls = [
            path
            for method, path in error_api.calls
            if method == "GET" and "break-glass-watchdog.yml/runs" in path
        ]
        self.assertEqual(len(runs_calls), 2)
        malformed_responses = [
            {"workflow_runs": []},
            {"workflow_runs": [], "total_count": "5"},
            {"workflow_runs": [], "total_count": True},
            {"workflow_runs": [], "total_count": -1},
            {"workflow_runs": [], "total_count": None},
            {"workflow_runs": None, "total_count": 0},
        ]
        for response in malformed_responses:
            api = FakeGitHubAPI(self.policy)
            api.watchdog_runs_response = copy.deepcopy(response)
            for kwargs in ({}, {"raise_errors": True}):
                with self.subTest(response=response, kwargs=kwargs), self.assertRaises(
                    common.GitHubApiError
                ) as ctx:
                    publish_policy.list_watchdog_runs(api, self.policy, **kwargs)
                self.assertEqual(str(ctx.exception), "invalid watchdog runs response on page 1")
                self.assertNotIsInstance(
                    ctx.exception, publish_policy.InventoryQueryInconsistent
                )
            runs_calls = [
                path
                for method, path in api.calls
                if method == "GET" and "break-glass-watchdog.yml/runs" in path
            ]
            self.assertEqual(len(runs_calls), 2)
            entries, error = publish_policy.list_validated_watchdog_runs(api, self.policy)
            self.assertEqual(entries, [])
            self.assertEqual(error, "runs_unreadable: invalid watchdog runs response on page 1")
            runs_calls = [
                path
                for method, path in api.calls
                if method == "GET" and "break-glass-watchdog.yml/runs" in path
            ]
            self.assertEqual(len(runs_calls), 3)

    def test_action_required_status_is_damaged_and_never_confirms_duplicate_or_supervisor_write(self):
        inputs = {
            "pr_number": BG5_PR,
            "head_sha": BG5_SHA,
            "expires_at": BG5_EXCEPTION["expires_at"],
            "watchdog_key": BG5_KEY,
            "chunk": 1,
        }
        for label, conclusion in (("null", None), ("string", "action_required")):
            with self.subTest(label=label):
                variant = self.fixture_variant(status="action_required", conclusion=conclusion)
                self.assertFalse(publish_policy.watchdog_run_record_complete(variant))
                self.assertFalse(publish_policy.watchdog_run_visible(variant))
                api = FakeGitHubAPI(self.policy)
                api.watchdog_runs.append(copy.deepcopy(variant))
                entries, error = publish_policy.list_validated_watchdog_runs(api, self.policy)
                self.assertEqual(entries, [])
                self.assertEqual(error, "run_identity_incomplete")

                snapshot_api = FakeGitHubAPI(self.policy)
                snapshot_api.dispatch_creates_run = False
                snapshot_api.watchdog_runs.append(copy.deepcopy(variant))
                sleeps = []
                snapshot = publish_policy.dispatch_and_confirm_watchdog(
                    snapshot_api,
                    self.policy,
                    self.descriptor(),
                    sleep_fn=sleeps.append,
                    max_attempts=2,
                    allow_existing=False,
                )
                self.assertFalse(snapshot["confirmed"])
                self.assertEqual(
                    snapshot["error"], "existing_snapshot_failed: run_identity_incomplete"
                )
                self.assertEqual(sleeps, [])
                self.assertEqual(snapshot_api.workflow_dispatches, [])
                self.assertFalse(any(method == "POST" for method, _ in snapshot_api.calls))

                dedupe_api = FakeGitHubAPI(self.policy)
                dedupe_api.watchdog_runs.append(copy.deepcopy(variant))
                sleeps = []
                dedupe = break_glass_watchdog.run_watch(
                    dedupe_api,
                    self.policy,
                    inputs,
                    now_fn=self.clock.now_fn,
                    sleep_fn=sleeps.append,
                    current_run_id=BG5_RUN_ID + 1,
                )
                self.assertEqual(dedupe["action"], "publish_failure")
                self.assertEqual(dedupe["reason"], "duplicate_check_failed")
                self.assertEqual(dedupe["sleep_seconds"], 0)
                self.assertNotIn("next_chunk", dedupe)
                self.assertEqual(sleeps, [2.0, 2.0])
                self.assertEqual(dedupe_api.statuses, [])
                self.assertEqual(dedupe_api.workflow_dispatches, [])

                event_api = FakeGitHubAPI(self.policy)
                event_result = break_glass_watchdog.run_supervise(
                    event_api,
                    self.policy,
                    event_name="workflow_run",
                    event={"workflow_run": copy.deepcopy(variant)},
                    now_fn=self.clock.now_fn,
                    sleep_fn=lambda _seconds: None,
                )
                self.assertEqual(event_result["action"], "skipped")
                self.assertEqual(event_result["reason"], "invalid_event")
                self.assertEqual(event_api.statuses, [])
                fetched_api = FakeGitHubAPI(self.policy)
                fetched_api.run_response_overrides[BG5_RUN_ID] = copy.deepcopy(variant)
                fetched_result = break_glass_watchdog.run_supervise(
                    fetched_api,
                    self.policy,
                    event_name="workflow_run",
                    event={"workflow_run": copy.deepcopy(self.fixture)},
                    now_fn=self.clock.now_fn,
                    sleep_fn=lambda _seconds: None,
                )
                self.assertEqual(fetched_result["action"], "skipped")
                self.assertEqual(fetched_result["reason"], "unverified_run")
                self.assertEqual(fetched_api.statuses, [])

    def test_completed_action_required_conclusion_valid_but_not_success_duplicate_or_supervisor_write(self):
        variant = self.fixture_variant(status="completed", conclusion="action_required")
        self.assertTrue(publish_policy.watchdog_run_record_complete(variant))
        self.assertTrue(publish_policy.watchdog_run_visible(variant))
        expected_identity = {
            "pr_number": BG5_PR,
            "head_sha": BG5_SHA,
            "watchdog_key": BG5_KEY,
            "chunk": 1,
        }
        self.assertEqual(
            publish_policy.watchdog_run_identity(
                self.policy, variant, workflow_id=WATCHDOG_WORKFLOW_ID, repo=REPO
            ),
            expected_identity,
        )
        api = FakeGitHubAPI(self.policy)
        api.watchdog_runs.append(copy.deepcopy(variant))
        entries, error = publish_policy.list_validated_watchdog_runs(api, self.policy)
        self.assertIsNone(error)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["identity"], expected_identity)
        found, lookup_error = publish_policy.find_handled_watchdog_run(
            api,
            self.policy,
            BG5_PR,
            BG5_SHA,
            BG5_KEY,
            1,
            workflow_id=WATCHDOG_WORKFLOW_ID,
        )
        self.assertIsNone(found)
        self.assertIsNone(lookup_error)

        dispatch_api = FakeGitHubAPI(self.policy)
        dispatch_api.watchdog_runs.append(copy.deepcopy(variant))
        sleeps = []
        dispatch = publish_policy.dispatch_and_confirm_watchdog(
            dispatch_api,
            self.policy,
            self.descriptor(),
            sleep_fn=sleeps.append,
            max_attempts=2,
        )
        self.assertTrue(dispatch["confirmed"])
        self.assertFalse(dispatch["existing"])
        self.assertNotEqual(dispatch["run_id"], BG5_RUN_ID)
        self.assertEqual(sleeps, [])
        self.assertEqual(len(dispatch_api.workflow_dispatches), 1)

        _exception, inputs = self.seed_bg5()
        self.api.watchdog_runs.append(copy.deepcopy(variant))
        result = self.run_watch(inputs, current_run_id=BG5_RUN_ID + 1)
        self.assertEqual(result["action"], "chain")
        self.assertEqual(result["next_chunk"], 2)
        self.assertEqual(result["sleep_seconds"], 19800)
        self.assertEqual(self.clock.sleeps, [19800])
        self.assertEqual(self.api.statuses, [])
        self.assertEqual(self.api.workflow_dispatches, [])

        supervise_api = FakeGitHubAPI(self.policy)
        supervise_api.run_response_overrides[BG5_RUN_ID] = copy.deepcopy(variant)
        supervised = break_glass_watchdog.run_supervise(
            supervise_api,
            self.policy,
            event_name="workflow_run",
            event={"workflow_run": copy.deepcopy(variant)},
            now_fn=self.clock.now_fn,
            sleep_fn=lambda _seconds: None,
        )
        self.assertEqual(supervised["action"], "skipped")
        self.assertEqual(supervised["reason"], "conclusion_action_required")
        self.assertEqual(supervise_api.statuses, [])

    def test_damaged_run_record_variants_fail_closed_everywhere(self):
        descriptor = self.descriptor()
        inputs = {
            "pr_number": BG5_PR,
            "head_sha": BG5_SHA,
            "expires_at": BG5_EXCEPTION["expires_at"],
            "watchdog_key": BG5_KEY,
            "chunk": 1,
        }
        for name, variant in self.damaged_run_variants():
            with self.subTest(variant=name):
                self.assertFalse(publish_policy.watchdog_run_record_complete(variant))
                api = FakeGitHubAPI(self.policy)
                api.watchdog_runs.append(copy.deepcopy(variant))
                entries, error = publish_policy.list_validated_watchdog_runs(api, self.policy)
                self.assertEqual(entries, [])
                self.assertEqual(error, "run_identity_incomplete")

                snapshot_api = FakeGitHubAPI(self.policy)
                snapshot_api.dispatch_creates_run = False
                snapshot_api.watchdog_runs.append(copy.deepcopy(variant))
                sleeps = []
                result = publish_policy.dispatch_and_confirm_watchdog(
                    snapshot_api,
                    self.policy,
                    descriptor,
                    sleep_fn=sleeps.append,
                    max_attempts=2,
                    allow_existing=False,
                )
                self.assertFalse(result["confirmed"])
                self.assertFalse(result["existing"])
                self.assertIsNone(result["run_id"])
                self.assertEqual(
                    result["error"], "existing_snapshot_failed: run_identity_incomplete"
                )
                self.assertEqual(sleeps, [])
                self.assertEqual(snapshot_api.workflow_dispatches, [])
                self.assertFalse(any(method == "POST" for method, _ in snapshot_api.calls))

                dedupe_api = FakeGitHubAPI(self.policy)
                dedupe_api.watchdog_runs.append(copy.deepcopy(variant))
                sleeps = []
                dedupe = break_glass_watchdog.run_watch(
                    dedupe_api,
                    self.policy,
                    inputs,
                    now_fn=self.clock.now_fn,
                    sleep_fn=sleeps.append,
                    current_run_id=BG5_RUN_ID + 1,
                )
                self.assertEqual(dedupe["action"], "publish_failure")
                self.assertEqual(dedupe["reason"], "duplicate_check_failed")
                self.assertEqual(dedupe["sleep_seconds"], 0)
                self.assertNotIn("next_chunk", dedupe)
                self.assertEqual(sleeps, [2.0, 2.0])
                self.assertEqual(dedupe_api.statuses, [])
                self.assertEqual(dedupe_api.workflow_dispatches, [])

    def test_foreign_complete_runs_remain_complete_and_ignored(self):
        for name, variant in self.foreign_run_variants():
            with self.subTest(variant=name):
                self.assertTrue(
                    publish_policy.watchdog_run_record_complete(variant), name
                )
                api = FakeGitHubAPI(self.policy)
                api.watchdog_runs.append(copy.deepcopy(variant))
                entries, error = publish_policy.list_validated_watchdog_runs(api, self.policy)
                self.assertEqual(entries, [])
                self.assertIsNone(error)
        for name, variant in self.correlation_mismatch_variants():
            with self.subTest(variant=name):
                self.assertTrue(
                    publish_policy.watchdog_run_record_complete(variant), name
                )

    def test_mixture_of_damaged_foreign_and_valid_runs_never_confirms(self):
        inputs = {
            "pr_number": BG5_PR,
            "head_sha": BG5_SHA,
            "expires_at": BG5_EXCEPTION["expires_at"],
            "watchdog_key": BG5_KEY,
            "chunk": 1,
        }
        cross_page = [self.make_filler_run(800000 + index) for index in range(200)]
        cross_page[5] = self.make_filler_run(52151666411)
        cross_page[50] = self.make_valid_fixture_run()
        cross_page[150] = self.fixture_variant(head_branch=MISSING, id=52151666410)
        cases = [
            ("damaged_first", self.mixture_runs(("damaged", "foreign", "valid"))),
            ("damaged_middle", self.mixture_runs(("valid", "damaged", "foreign"))),
            ("damaged_last", self.mixture_runs(("foreign", "valid", "damaged"))),
            ("cross_pages", cross_page),
        ]
        for label, runs in cases:
            with self.subTest(case=label):
                api = FakeGitHubAPI(self.policy)
                api.watchdog_runs = copy.deepcopy(runs)
                entries, error = publish_policy.list_validated_watchdog_runs(api, self.policy)
                self.assertEqual(entries, [])
                self.assertEqual(error, "run_identity_incomplete")

                snapshot_api = FakeGitHubAPI(self.policy)
                snapshot_api.dispatch_creates_run = False
                snapshot_api.watchdog_runs = copy.deepcopy(runs)
                sleeps = []
                snapshot = publish_policy.dispatch_and_confirm_watchdog(
                    snapshot_api,
                    self.policy,
                    self.descriptor(),
                    sleep_fn=sleeps.append,
                    max_attempts=2,
                    allow_existing=False,
                )
                self.assertFalse(snapshot["confirmed"])
                self.assertFalse(snapshot["existing"])
                self.assertIsNone(snapshot["run_id"])
                self.assertEqual(
                    snapshot["error"], "existing_snapshot_failed: run_identity_incomplete"
                )
                self.assertEqual(sleeps, [])
                self.assertEqual(snapshot_api.workflow_dispatches, [])
                self.assertFalse(any(method == "POST" for method, _ in snapshot_api.calls))

                dedupe_api = FakeGitHubAPI(self.policy)
                dedupe_api.watchdog_runs = copy.deepcopy(runs)
                sleeps = []
                dedupe = break_glass_watchdog.run_watch(
                    dedupe_api,
                    self.policy,
                    inputs,
                    now_fn=self.clock.now_fn,
                    sleep_fn=sleeps.append,
                    current_run_id=BG5_RUN_ID + 1,
                )
                self.assertEqual(dedupe["action"], "publish_failure")
                self.assertEqual(dedupe["reason"], "duplicate_check_failed")
                self.assertEqual(dedupe["sleep_seconds"], 0)
                self.assertNotIn("next_chunk", dedupe)
                self.assertEqual(sleeps, [2.0, 2.0])
                self.assertEqual(dedupe_api.statuses, [])
                self.assertEqual(dedupe_api.workflow_dispatches, [])

                chain_api = FakeGitHubAPI(self.policy)
                chain_api.watchdog_runs = copy.deepcopy(runs)
                chain_inputs = {**inputs, "chunk": 2}
                env = {
                    **self.env_for(chain_inputs),
                    "WATCHDOG_RUN_ID": str(BG5_RUN_ID),
                }
                stdout = io.StringIO()
                with contextlib.redirect_stdout(stdout):
                    rc = break_glass_watchdog.main(
                        ["--mode", "dispatch", "--security-dir", str(SECURITY_DIR)],
                        client=chain_api,
                        now_fn=self.clock.now_fn,
                        sleep_fn=self.clock.sleep_fn,
                        env=env,
                    )
                self.assertEqual(rc, 1)
                payload = json.loads(stdout.getvalue())
                self.assertEqual(payload["action"], "dispatch_failed")
                self.assertFalse(payload["confirmed"])
                self.assertEqual(
                    payload["error"],
                    "next_chunk_lookup_failed: run_identity_incomplete",
                )
                self.assertEqual(chain_api.workflow_dispatches, [])
                self.assertFalse(any(method == "POST" for method, _ in chain_api.calls))

    def test_mixture_damaged_after_post_fails_confirmation_unverifiable(self):
        mixed = self.mixture_runs(("valid", "foreign", "damaged"))
        api = AfterDispatchRunsAPI(self.policy, mixed)
        sleeps = []
        result = publish_policy.dispatch_and_confirm_watchdog(
            api,
            self.policy,
            self.descriptor(),
            sleep_fn=sleeps.append,
            max_attempts=2,
            allow_existing=False,
        )
        self.assertFalse(result["confirmed"])
        self.assertFalse(result["existing"])
        self.assertIsNone(result["run_id"])
        self.assertEqual(result["error"], "watchdog_runs_unverifiable")
        self.assertEqual(sleeps, [2.0])
        self.assertEqual(len(api.workflow_dispatches), 1)
        self.assertEqual(api.statuses, [])

    def test_supervisor_damaged_records_with_mixture_never_write_status(self):
        for name, variant in self.damaged_run_variants():
            with self.subTest(variant=name):
                event_run = copy.deepcopy(variant)
                event_run["id"] = 52151666410
                damaged = copy.deepcopy(event_run)
                api = FakeGitHubAPI(self.policy)
                api.watchdog_runs = [
                    damaged,
                    self.make_filler_run(52151666411),
                    self.make_valid_fixture_run(),
                ]
                result = break_glass_watchdog.run_supervise(
                    api,
                    self.policy,
                    event_name="workflow_run",
                    event={"workflow_run": event_run},
                    now_fn=self.clock.now_fn,
                    sleep_fn=self.clock.sleep_fn,
                )
                self.assertIn(result["action"], ("skipped", "error"))
                self.assertEqual(api.statuses, [])


class _FakeHTTPResponse:
    def __init__(self, status=200, body=b'{"ok": true}', headers=None):
        self.status = status
        self._body = body
        self.headers = headers or {}

    def read(self, *args):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _http_error(code, headers=None, body=b'{"message": "error"}'):
    return urllib.error.HTTPError(
        "https://api.github.com/repos/x/y",
        code,
        "HTTP error",
        dict(headers or {}),
        io.BytesIO(body),
    )


class GitHubClientRateLimitTests(unittest.TestCase):
    def make_client(self, max_wait=60.0):
        return common.GitHubClient(
            token="test-token", repo=REPO, max_rate_limit_wait_seconds=max_wait
        )

    def test_default_rate_limit_wait_budget_is_60_seconds(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            client = common.GitHubClient(token="test-token", repo=REPO)
        self.assertEqual(client.max_rate_limit_wait_seconds, 60.0)

    def test_default_request_retries_and_artifact_http_requests_constants(self):
        self.assertEqual(common.DEFAULT_REQUEST_RETRIES, 3)
        self.assertEqual(common.ARTIFACT_DOWNLOAD_HTTP_REQUESTS, 2)

    def test_transport_retries_use_total_attempts_semantics(self):
        responses = [
            _http_error(503),
            _http_error(502),
            _FakeHTTPResponse(),
        ]
        with mock.patch("urllib.request.urlopen", side_effect=responses) as urlopen, \
                mock.patch("time.sleep") as sleep:
            result = self.make_client().request("GET", "/repos/x/y/actions/runs")
        self.assertEqual(result, {"ok": True})
        self.assertEqual(urlopen.call_count, common.DEFAULT_REQUEST_RETRIES)
        self.assertEqual(sleep.call_args_list, [mock.call(1), mock.call(2)])

    def test_persistent_transport_errors_stop_after_total_attempts(self):
        responses = [_http_error(503), _http_error(503), _http_error(503)]
        with mock.patch("urllib.request.urlopen", side_effect=responses) as urlopen, \
                mock.patch("time.sleep") as sleep:
            with self.assertRaises(common.GitHubApiError) as ctx:
                self.make_client().request("GET", "/repos/x/y/actions/runs")
        self.assertIn("returned HTTP 503", str(ctx.exception))
        self.assertEqual(urlopen.call_count, common.DEFAULT_REQUEST_RETRIES)
        self.assertEqual(len(responses), common.DEFAULT_REQUEST_RETRIES)
        self.assertEqual(sleep.call_args_list, [mock.call(1), mock.call(2)])

    def test_rate_limit_retry_consumes_one_total_attempt(self):
        responses = [
            _http_error(429, {"retry-after": "5"}),
            _http_error(503),
            _FakeHTTPResponse(),
        ]
        with mock.patch("urllib.request.urlopen", side_effect=responses) as urlopen, \
                mock.patch("time.sleep") as sleep, \
                mock.patch("time.time", return_value=1000.0):
            result = self.make_client().request("GET", "/repos/x/y/actions/runs")
        self.assertEqual(result, {"ok": True})
        self.assertEqual(urlopen.call_count, common.DEFAULT_REQUEST_RETRIES)
        self.assertEqual(sleep.call_args_list, [mock.call(5.0), mock.call(2)])

    def test_403_rate_limit_with_reset_within_budget_sleeps_once_and_retries(self):
        responses = [
            _http_error(
                403, {"x-ratelimit-remaining": "0", "x-ratelimit-reset": "1030"}
            ),
            _FakeHTTPResponse(),
        ]
        with mock.patch("urllib.request.urlopen", side_effect=responses) as urlopen, \
                mock.patch("time.sleep") as sleep, \
                mock.patch("time.time", return_value=1000.0):
            result = self.make_client().request("GET", "/repos/x/y/actions/runs")
        self.assertEqual(result, {"ok": True})
        self.assertEqual(urlopen.call_count, 2)
        sleep.assert_called_once_with(30.0)

    def test_403_rate_limit_retry_after_http_date_within_budget_sleeps_and_retries(self):
        retry_at = email.utils.formatdate(1045, usegmt=True)
        responses = [
            _http_error(403, {"retry-after": retry_at}),
            _FakeHTTPResponse(),
        ]
        with mock.patch("urllib.request.urlopen", side_effect=responses) as urlopen, \
                mock.patch("time.sleep") as sleep, \
                mock.patch("time.time", return_value=1000.0):
            result = self.make_client().request("GET", "/repos/x/y/actions/runs")
        self.assertEqual(result, {"ok": True})
        self.assertEqual(urlopen.call_count, 2)
        sleep.assert_called_once_with(45.0)

    def test_429_retry_after_over_budget_raises_without_sleep_or_retry(self):
        with mock.patch(
            "urllib.request.urlopen",
            side_effect=[_http_error(429, {"retry-after": "120"})],
        ) as urlopen, mock.patch("time.sleep") as sleep, mock.patch(
            "time.time", return_value=1000.0
        ):
            with self.assertRaises(common.RateLimitError) as ctx:
                self.make_client().request("GET", "/repos/x/y/actions/runs")
        self.assertIn("GitHub API rate limited", str(ctx.exception))
        self.assertIn("exceeds budget", str(ctx.exception))
        self.assertEqual(urlopen.call_count, 1)
        sleep.assert_not_called()

    def test_403_rate_limit_without_usable_reset_header_raises_without_sleep(self):
        with mock.patch(
            "urllib.request.urlopen",
            side_effect=[_http_error(403, {"x-ratelimit-remaining": "0"})],
        ) as urlopen, mock.patch("time.sleep") as sleep:
            with self.assertRaises(common.RateLimitError) as ctx:
                self.make_client().request("GET", "/repos/x/y/actions/runs")
        self.assertIn("GitHub API rate limited", str(ctx.exception))
        self.assertEqual(urlopen.call_count, 1)
        sleep.assert_not_called()

    def test_persistent_429_retries_once_then_raises_persisted(self):
        responses = [
            _http_error(429, {"retry-after": "5"}),
            _http_error(429, {"retry-after": "5"}),
        ]
        with mock.patch("urllib.request.urlopen", side_effect=responses) as urlopen, \
                mock.patch("time.sleep") as sleep, \
                mock.patch("time.time", return_value=1000.0):
            with self.assertRaises(common.RateLimitError) as ctx:
                self.make_client().request("GET", "/repos/x/y/actions/runs")
        self.assertIn("rate limit persisted", str(ctx.exception))
        self.assertEqual(urlopen.call_count, 2)
        sleep.assert_called_once_with(5.0)

    def test_403_non_rate_limit_returns_tuple_and_request_raises_http_403(self):
        def raise_forbidden(*args, **kwargs):
            raise _http_error(403, {}, b'{"message": "forbidden"}')

        with mock.patch(
            "urllib.request.urlopen", side_effect=raise_forbidden
        ) as urlopen, mock.patch("time.sleep") as sleep:
            client = self.make_client()
            status, headers, data = client._request_raw(
                "GET", "https://api.github.com/repos/x/y"
            )
            self.assertEqual(status, 403)
            self.assertEqual(headers, {})
            self.assertEqual(data, b'{"message": "forbidden"}')
            with self.assertRaises(common.GitHubApiError) as ctx:
                client.request("GET", "/repos/x/y")
            self.assertIn("returned HTTP 403", str(ctx.exception))
        self.assertEqual(urlopen.call_count, 2)
        sleep.assert_not_called()


def _json_http_response(payload, status=200):
    return _FakeHTTPResponse(
        status=status,
        body=json.dumps(payload).encode("utf-8"),
        headers={"content-type": "application/json"},
    )


class _PhysicalHTTP:
    """Mock urllib.request.urlopen callable recording every physical request."""

    def __init__(self, handler):
        self.handler = handler
        self.calls: list[tuple[str, str]] = []

    def __call__(self, request, timeout=None):
        method = request.get_method()
        url = request.full_url
        self.calls.append((method, url))
        result = self.handler(method, url, len(self.calls))
        if isinstance(result, BaseException):
            raise result
        return result

    def runs_calls(self) -> list[str]:
        return [
            url
            for _, url in self.calls
            if "/break-glass-watchdog.yml/runs" in url
        ]

    def post_calls(self) -> list[tuple[str, str]]:
        return [(method, url) for method, url in self.calls if method == "POST"]


class InventoryErrorClassificationHTTPTests(WatchdogTestCase):
    def make_client(self):
        return common.GitHubClient(
            token="test-token", repo=REPO, max_rate_limit_wait_seconds=60
        )

    def descriptor(self):
        return {
            "pr_number": BG5_PR,
            "head_sha": BG5_SHA,
            "expires_at": BG5_EXCEPTION["expires_at"],
            "watchdog_key": BG5_KEY,
            "chunk": 1,
        }

    def workflow_route_handler(self, runs_handler):
        def handler(method, url, call_index):
            if "/break-glass-watchdog.yml/runs" in url:
                return runs_handler(method, url, call_index)
            if url.startswith("https://api.github.com/repos/") and url.endswith(
                "/actions/workflows/break-glass-watchdog.yml"
            ):
                return _json_http_response(
                    {
                        "id": WATCHDOG_WORKFLOW_ID,
                        "path": ".github/workflows/break-glass-watchdog.yml",
                        "name": "Break-glass Watchdog",
                        "state": "active",
                    }
                )
            raise AssertionError(f"unexpected physical request {method} {url}")

        return handler

    def test_429_over_budget_single_physical_call_and_no_inventory_retry(self):
        client = self.make_client()
        recorder = _PhysicalHTTP(
            lambda method, url, index: _http_error(429, {"retry-after": "120"})
        )
        with mock.patch("urllib.request.urlopen", side_effect=recorder) as urlopen, \
                mock.patch("time.sleep") as sleep, \
                mock.patch("time.time", return_value=1000.0):
            with self.assertRaises(common.RateLimitError) as ctx:
                publish_policy.list_watchdog_runs(client, self.policy)
        self.assertEqual(
            str(ctx.exception),
            "GitHub API rate limited (HTTP 429); wait 120.0s exceeds budget 60.0s",
        )
        self.assertIsInstance(ctx.exception, common.PipelineError)
        self.assertNotIsInstance(ctx.exception, publish_policy.InventoryQueryInconsistent)
        self.assertEqual(urlopen.call_count, 1)
        self.assertEqual(len(recorder.runs_calls()), 1)
        sleep.assert_not_called()
        self.assertEqual(
            self.policy["break_glass"]["watchdog"]["inventory_query_attempts"], 2
        )

        fetch_recorder = _PhysicalHTTP(
            lambda method, url, index: _http_error(429, {"retry-after": "120"})
        )
        with mock.patch("urllib.request.urlopen", side_effect=fetch_recorder) as fetch_urlopen, \
                mock.patch("time.sleep") as fetch_sleep, \
                mock.patch("time.time", return_value=1000.0):
            with self.assertRaises(common.RateLimitError):
                publish_policy._fetch_watchdog_inventory_query(
                    client, self.policy, [("event", "workflow_dispatch")]
                )
        self.assertEqual(fetch_urlopen.call_count, 1)
        self.assertEqual(len(fetch_recorder.runs_calls()), 1)
        fetch_sleep.assert_not_called()

    def test_429_over_budget_list_validated_and_dispatch_fail_closed_without_post(self):
        client = self.make_client()
        recorder = _PhysicalHTTP(
            self.workflow_route_handler(
                lambda method, url, index: _http_error(429, {"retry-after": "120"})
            )
        )
        with mock.patch("urllib.request.urlopen", side_effect=recorder) as urlopen, \
                mock.patch("time.sleep") as sleep, \
                mock.patch("time.time", return_value=1000.0):
            entries, error = publish_policy.list_validated_watchdog_runs(
                client, self.policy
            )
        self.assertEqual(entries, [])
        self.assertIsNotNone(error)
        self.assertIn("rate limit", error.lower())
        self.assertEqual(urlopen.call_count, 2)
        self.assertEqual(len(recorder.runs_calls()), 1)
        sleep.assert_not_called()

        dispatch_recorder = _PhysicalHTTP(
            self.workflow_route_handler(
                lambda method, url, index: _http_error(429, {"retry-after": "120"})
            )
        )
        sleeps = []
        with mock.patch("urllib.request.urlopen", side_effect=dispatch_recorder) as dispatch_urlopen, \
                mock.patch("time.sleep") as http_sleep, \
                mock.patch("time.time", return_value=1000.0):
            result = publish_policy.dispatch_and_confirm_watchdog(
                client,
                self.policy,
                self.descriptor(),
                sleep_fn=sleeps.append,
                max_attempts=2,
            )
        self.assertFalse(result["confirmed"])
        self.assertFalse(result["existing"])
        self.assertIsNone(result["run_id"])
        self.assertIn("active_lookup_failed", result["error"])
        self.assertIn("rate limit", result["error"].lower())
        self.assertEqual(sleeps, [2.0, 2.0])
        self.assertEqual(len(dispatch_recorder.runs_calls()), 3)
        self.assertEqual(dispatch_recorder.post_calls(), [])
        self.assertEqual(
            dispatch_urlopen.call_count,
            1 + len(dispatch_recorder.runs_calls()),
        )
        http_sleep.assert_not_called()

        snapshot_recorder = _PhysicalHTTP(
            self.workflow_route_handler(
                lambda method, url, index: _http_error(429, {"retry-after": "120"})
            )
        )
        sleeps = []
        with mock.patch("urllib.request.urlopen", side_effect=snapshot_recorder), \
                mock.patch("time.sleep") as http_sleep, \
                mock.patch("time.time", return_value=1000.0):
            snapshot = publish_policy.dispatch_and_confirm_watchdog(
                client,
                self.policy,
                self.descriptor(),
                sleep_fn=sleeps.append,
                max_attempts=2,
                allow_existing=False,
            )
        self.assertFalse(snapshot["confirmed"])
        self.assertIsNone(snapshot["run_id"])
        self.assertIn("existing_snapshot_failed", snapshot["error"])
        self.assertIn("rate limit", snapshot["error"].lower())
        self.assertEqual(sleeps, [])
        self.assertEqual(len(snapshot_recorder.runs_calls()), 1)
        self.assertEqual(snapshot_recorder.post_calls(), [])
        http_sleep.assert_not_called()

    def test_403_rate_limit_without_usable_header_single_call_no_retry(self):
        client = self.make_client()
        recorder = _PhysicalHTTP(
            lambda method, url, index: _http_error(
                403, {"x-ratelimit-remaining": "0"}
            )
        )
        with mock.patch("urllib.request.urlopen", side_effect=recorder) as urlopen, \
                mock.patch("time.sleep") as sleep, \
                mock.patch("time.time", return_value=1000.0):
            with self.assertRaises(common.RateLimitError) as ctx:
                publish_policy.list_watchdog_runs(client, self.policy)
        self.assertEqual(
            str(ctx.exception),
            "GitHub API rate limited (HTTP 403) without usable reset header",
        )
        self.assertIsInstance(ctx.exception, common.PipelineError)
        self.assertEqual(urlopen.call_count, 1)
        self.assertEqual(len(recorder.runs_calls()), 1)
        sleep.assert_not_called()

        validated_recorder = _PhysicalHTTP(
            self.workflow_route_handler(
                lambda method, url, index: _http_error(
                    403, {"x-ratelimit-remaining": "0"}
                )
            )
        )
        with mock.patch("urllib.request.urlopen", side_effect=validated_recorder) as validated_urlopen, \
                mock.patch("time.sleep") as validated_sleep, \
                mock.patch("time.time", return_value=1000.0):
            entries, error = publish_policy.list_validated_watchdog_runs(
                client, self.policy
            )
        self.assertEqual(entries, [])
        self.assertIsNotNone(error)
        self.assertIn("without usable reset header", error)
        self.assertEqual(validated_urlopen.call_count, 2)
        self.assertEqual(len(validated_recorder.runs_calls()), 1)
        validated_sleep.assert_not_called()

    def test_persistent_429_client_retry_only_no_inventory_retry_or_confirmation(self):
        client = self.make_client()
        recorder = _PhysicalHTTP(
            lambda method, url, index: _http_error(429, {"retry-after": "5"})
        )
        with mock.patch("urllib.request.urlopen", side_effect=recorder) as urlopen, \
                mock.patch("time.sleep") as sleep, \
                mock.patch("time.time", return_value=1000.0):
            with self.assertRaises(common.RateLimitError) as ctx:
                publish_policy.list_watchdog_runs(client, self.policy)
        self.assertEqual(
            str(ctx.exception),
            "GitHub API rate limit persisted (HTTP 429)",
        )
        self.assertEqual(urlopen.call_count, 2)
        self.assertEqual(len(recorder.runs_calls()), 2)
        self.assertEqual(sleep.call_args_list, [mock.call(5.0)])

        fetch_recorder = _PhysicalHTTP(
            lambda method, url, index: _http_error(429, {"retry-after": "5"})
        )
        with mock.patch("urllib.request.urlopen", side_effect=fetch_recorder) as fetch_urlopen, \
                mock.patch("time.sleep") as fetch_sleep, \
                mock.patch("time.time", return_value=1000.0):
            with self.assertRaises(common.RateLimitError) as fetch_ctx:
                publish_policy._fetch_watchdog_inventory_query(
                    client, self.policy, [("event", "workflow_dispatch")]
                )
        self.assertEqual(str(fetch_ctx.exception), "GitHub API rate limit persisted (HTTP 429)")
        self.assertEqual(fetch_urlopen.call_count, 2)
        self.assertEqual(len(fetch_recorder.runs_calls()), 2)
        self.assertEqual(fetch_sleep.call_args_list, [mock.call(5.0)])

        dispatch_recorder = _PhysicalHTTP(
            self.workflow_route_handler(
                lambda method, url, index: _http_error(429, {"retry-after": "5"})
            )
        )
        sleeps = []
        with mock.patch("urllib.request.urlopen", side_effect=dispatch_recorder) as dispatch_urlopen, \
                mock.patch("time.sleep") as http_sleep, \
                mock.patch("time.time", return_value=1000.0):
            result = publish_policy.dispatch_and_confirm_watchdog(
                client,
                self.policy,
                self.descriptor(),
                sleep_fn=sleeps.append,
                max_attempts=2,
                allow_existing=False,
            )
        self.assertFalse(result["confirmed"])
        self.assertFalse(result["existing"])
        self.assertIsNone(result["run_id"])
        self.assertIn("existing_snapshot_failed", result["error"])
        self.assertIn("rate limit persisted", result["error"])
        self.assertEqual(sleeps, [])
        self.assertEqual(len(dispatch_recorder.runs_calls()), 2)
        self.assertEqual(dispatch_recorder.post_calls(), [])
        self.assertEqual(dispatch_urlopen.call_count, 3)
        self.assertEqual(http_sleep.call_args_list, [mock.call(5.0)])

    def test_transport_error_exhausted_no_inventory_retry(self):
        client = self.make_client()
        recorder = _PhysicalHTTP(
            lambda method, url, index: urllib.error.URLError("network down")
        )
        with mock.patch("urllib.request.urlopen", side_effect=recorder) as urlopen, \
                mock.patch("time.sleep") as sleep, \
                mock.patch("time.time", return_value=1000.0):
            with self.assertRaises(common.TransportError) as ctx:
                publish_policy.list_watchdog_runs(client, self.policy)
        self.assertEqual(str(ctx.exception), "GitHub API request failed: URLError")
        self.assertIsInstance(ctx.exception, common.PipelineError)
        self.assertEqual(urlopen.call_count, common.DEFAULT_REQUEST_RETRIES)
        self.assertEqual(urlopen.call_count, 3)
        self.assertEqual(len(recorder.runs_calls()), 3)
        self.assertEqual(sleep.call_args_list, [mock.call(1), mock.call(2)])

    def test_persistent_503_uses_three_client_attempts_without_inventory_retry(self):
        client = self.make_client()
        recorder = _PhysicalHTTP(
            lambda method, url, index: _http_error(503)
        )
        with mock.patch("urllib.request.urlopen", side_effect=recorder) as urlopen, \
                mock.patch("time.sleep") as sleep, \
                mock.patch("time.time", return_value=1000.0):
            with self.assertRaises(common.GitHubApiError) as ctx:
                publish_policy.list_watchdog_runs(client, self.policy)
        self.assertIn("returned HTTP 503", str(ctx.exception))
        self.assertIsInstance(ctx.exception, common.PipelineError)
        self.assertNotIsInstance(ctx.exception, common.TransportError)
        self.assertEqual(urlopen.call_count, common.DEFAULT_REQUEST_RETRIES)
        self.assertEqual(urlopen.call_count, 3)
        self.assertEqual(len(recorder.runs_calls()), 3)
        self.assertEqual(sleep.call_args_list, [mock.call(1), mock.call(2)])

    def test_api_error_403_non_rate_limit_and_invalid_json_no_inventory_retry(self):
        client = self.make_client()
        recorder = _PhysicalHTTP(
            lambda method, url, index: _http_error(
                403, {}, b'{"message": "forbidden"}'
            )
        )
        with mock.patch("urllib.request.urlopen", side_effect=recorder) as urlopen, \
                mock.patch("time.sleep") as sleep, \
                mock.patch("time.time", return_value=1000.0):
            with self.assertRaises(common.GitHubApiError) as ctx:
                publish_policy.list_watchdog_runs(client, self.policy)
        self.assertIn("returned HTTP 403", str(ctx.exception))
        self.assertNotIsInstance(ctx.exception, common.RateLimitError)
        self.assertNotIsInstance(ctx.exception, publish_policy.InventoryQueryInconsistent)
        self.assertEqual(urlopen.call_count, 1)
        self.assertEqual(len(recorder.runs_calls()), 1)
        sleep.assert_not_called()

        invalid_json_recorder = _PhysicalHTTP(
            lambda method, url, index: _FakeHTTPResponse(200, b"{not-json")
        )
        with mock.patch("urllib.request.urlopen", side_effect=invalid_json_recorder) as invalid_urlopen, \
                mock.patch("time.sleep") as invalid_sleep, \
                mock.patch("time.time", return_value=1000.0):
            with self.assertRaises(common.GitHubApiError) as invalid_ctx:
                publish_policy.list_watchdog_runs(client, self.policy)
        self.assertIn("invalid JSON", str(invalid_ctx.exception))
        self.assertNotIsInstance(
            invalid_ctx.exception, publish_policy.InventoryQueryInconsistent
        )
        self.assertEqual(invalid_urlopen.call_count, 1)
        self.assertEqual(len(invalid_json_recorder.runs_calls()), 1)
        invalid_sleep.assert_not_called()

    def test_malformed_page_response_is_api_error_read_once_without_restart(self):
        client = self.make_client()
        variants = [
            ("missing_workflow_runs", {}),
            ("non_dict", "not-a-dict"),
            ("invalid_total_count", {"workflow_runs": [], "total_count": "5"}),
        ]
        for name, page2_payload in variants:
            with self.subTest(variant=name):
                def handler(method, url, index, payload=page2_payload):
                    query = parse_qs(urlparse(url).query)
                    page = int((query.get("page") or ["1"])[0])
                    if page == 1:
                        return _json_http_response(
                            {
                                "total_count": 150,
                                "workflow_runs": [
                                    {"id": 600000 + offset} for offset in range(100)
                                ],
                            }
                        )
                    return _json_http_response(payload)

                recorder = _PhysicalHTTP(handler)
                with mock.patch("urllib.request.urlopen", side_effect=recorder) as urlopen, \
                        mock.patch("time.sleep") as sleep, \
                        mock.patch("time.time", return_value=1000.0):
                    with self.assertRaises(common.GitHubApiError) as ctx:
                        publish_policy.list_watchdog_runs(client, self.policy)
                self.assertEqual(
                    str(ctx.exception), "invalid watchdog runs response on page 2"
                )
                self.assertNotIsInstance(
                    ctx.exception, publish_policy.InventoryQueryInconsistent
                )
                self.assertEqual(urlopen.call_count, 2)
                self.assertEqual(len(recorder.runs_calls()), 2)
                pages = [
                    int(parse_qs(urlparse(url).query)["page"][0])
                    for _, url in recorder.calls
                ]
                self.assertEqual(pages, [1, 2])
                sleep.assert_not_called()

    def test_pagination_inconsistency_retries_both_complete_attempts_then_succeeds(self):
        client = self.make_client()
        page1_calls = 0

        def handler(method, url, index):
            nonlocal page1_calls
            query = parse_qs(urlparse(url).query)
            page = int((query.get("page") or ["1"])[0])
            if page == 1:
                page1_calls += 1
                return _json_http_response(
                    {"total_count": 2, "workflow_runs": [{"id": 1}]}
                )
            if page1_calls == 1:
                return _json_http_response(
                    {"total_count": 3, "workflow_runs": [{"id": 2}]}
                )
            return _json_http_response(
                {"total_count": 2, "workflow_runs": [{"id": 2}]}
            )

        recorder = _PhysicalHTTP(handler)
        with mock.patch("urllib.request.urlopen", side_effect=recorder) as urlopen, \
                mock.patch("time.sleep") as sleep, \
                mock.patch("time.time", return_value=1000.0):
            runs = publish_policy._fetch_watchdog_inventory_query(
                client,
                self.policy,
                [("event", "workflow_dispatch")],
                per_page=1,
            )
        self.assertEqual([int(run["id"]) for run in runs], [1, 2])
        self.assertEqual(urlopen.call_count, 4)
        pages = [
            int(parse_qs(urlparse(url).query)["page"][0])
            for _, url in recorder.calls
        ]
        self.assertEqual(pages, [1, 2, 1, 2])
        self.assertEqual(page1_calls, 2)
        sleep.assert_not_called()

    def test_persistent_pagination_inconsistency_attempts_configured_queries(self):
        client = self.make_client()
        for attempts in (2, 3):
            with self.subTest(attempts=attempts):
                policy = copy.deepcopy(self.policy)
                policy["break_glass"]["watchdog"]["inventory_query_attempts"] = attempts
                pages = []

                def handler(method, url, index):
                    query = parse_qs(urlparse(url).query)
                    page = int((query.get("page") or ["1"])[0])
                    pages.append(page)
                    if page == 1:
                        return _json_http_response(
                            {"total_count": 2, "workflow_runs": [{"id": 1}]}
                        )
                    return _json_http_response(
                        {"total_count": 3, "workflow_runs": [{"id": 2}]}
                    )

                recorder = _PhysicalHTTP(handler)
                with mock.patch("urllib.request.urlopen", side_effect=recorder) as urlopen, \
                        mock.patch("time.sleep") as sleep, \
                        mock.patch("time.time", return_value=1000.0):
                    with self.assertRaises(common.PipelineError) as ctx:
                        publish_policy._fetch_watchdog_inventory_query(
                            client,
                            policy,
                            [("event", "workflow_dispatch")],
                            per_page=1,
                        )
                self.assertNotIsInstance(
                    ctx.exception, publish_policy.InventoryQueryInconsistent
                )
                self.assertEqual(
                    str(ctx.exception),
                    "watchdog runs inventory total_count changed on page 2: expected 2, got 3",
                )
                self.assertEqual(urlopen.call_count, attempts * 2)
                self.assertEqual(pages, [1, 2] * attempts)
                self.assertEqual(pages.count(1), attempts)
                self.assertEqual(
                    pages.count(1),
                    policy["break_glass"]["watchdog"]["inventory_query_attempts"],
                )
                sleep.assert_not_called()


class RateLimitWatchdogTests(WatchdogTestCase):
    class RateLimitedRunsAPI(FakeGitHubAPI):
        def __init__(self, policy, *, fail_after_dispatch):
            super().__init__(policy)
            self.fail_after_dispatch = fail_after_dispatch
            self.dispatched = False
            self.runs_request_count = 0

        def request(self, method, path, payload=None, expected=(200,)):
            if method == "POST" and path.endswith("/dispatches"):
                self.dispatched = True
            is_runs = method == "GET" and path.split("?", 1)[0].endswith("/runs")
            if is_runs and (not self.fail_after_dispatch or self.dispatched):
                self.runs_request_count += 1
                raise common.RateLimitError(
                    "GitHub API rate limited (HTTP 429); wait 120.0s exceeds budget 60.0s"
                )
            return super().request(method, path, payload, expected)

    def test_rate_limit_error_never_produces_empty_inventory_or_positive_confirmation(self):
        verify_attempts = int(
            self.policy["break_glass"]["watchdog"]["verify_attempts"]
        )
        descriptor = {
            "pr_number": BG5_PR,
            "head_sha": BG5_SHA,
            "expires_at": BG5_EXCEPTION["expires_at"],
            "watchdog_key": BG5_KEY,
            "chunk": 1,
        }
        with self.subTest(case="list_watchdog_runs_raises"):
            api = self.RateLimitedRunsAPI(self.policy, fail_after_dispatch=False)
            with self.assertRaises(common.RateLimitError) as ctx:
                publish_policy.list_watchdog_runs(api, self.policy)
            self.assertIn("rate limit", str(ctx.exception).lower())
            self.assertEqual(api.runs_request_count, 1)
        with self.subTest(case="list_validated_explicit_error"):
            api = self.RateLimitedRunsAPI(self.policy, fail_after_dispatch=False)
            entries, error = publish_policy.list_validated_watchdog_runs(
                api, self.policy
            )
            self.assertEqual(entries, [])
            self.assertIsNotNone(error)
            self.assertIn("rate limit", error.lower())
            self.assertEqual(api.runs_request_count, 1)
        with self.subTest(case="watch_dedupe_fails_closed"):
            self.api = self.RateLimitedRunsAPI(self.policy, fail_after_dispatch=False)
            self.clock = FakeClock(self.start_now)
            _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
            sleeps = []
            watched = self.run_watch(
                inputs, current_run_id=900, sleep_fn=sleeps.append
            )
            self.assertEqual(watched["action"], "publish_failure")
            self.assertEqual(watched["reason"], "duplicate_check_failed")
            self.assertEqual(watched["sleep_seconds"], 0)
            self.assertNotIn("next_chunk", watched)
            self.assertEqual(sleeps, [2.0, 2.0])
            self.assertEqual(self.api.runs_request_count, verify_attempts)
            self.assertEqual(self.api.statuses, [])
            self.assertEqual(self.api.workflow_dispatches, [])
            self.assertFalse(
                any(status["state"] == "success" for status in self.api.statuses)
            )
        with self.subTest(case="publisher_dispatch_active_lookup"):
            api = self.RateLimitedRunsAPI(self.policy, fail_after_dispatch=False)
            sleeps = []
            result = publish_policy.dispatch_and_confirm_watchdog(
                api,
                self.policy,
                descriptor,
                sleep_fn=sleeps.append,
                max_attempts=2,
            )
            self.assertFalse(result["confirmed"])
            self.assertFalse(result["existing"])
            self.assertIsNone(result["run_id"])
            self.assertIn("active_lookup_failed", result["error"])
            self.assertIn("rate limit", result["error"].lower())
            self.assertEqual(sleeps, [2.0, 2.0])
            self.assertEqual(api.runs_request_count, verify_attempts)
            self.assertEqual(api.workflow_dispatches, [])
            self.assertFalse(any(method == "POST" for method, _ in api.calls))
            self.assertEqual(api.statuses, [])
        with self.subTest(case="publisher_dispatch_snapshot"):
            api = self.RateLimitedRunsAPI(self.policy, fail_after_dispatch=False)
            sleeps = []
            result = publish_policy.dispatch_and_confirm_watchdog(
                api,
                self.policy,
                descriptor,
                sleep_fn=sleeps.append,
                max_attempts=2,
                allow_existing=False,
            )
            self.assertFalse(result["confirmed"])
            self.assertIsNone(result["run_id"])
            self.assertIn("existing_snapshot_failed", result["error"])
            self.assertIn("rate limit", result["error"].lower())
            self.assertEqual(sleeps, [])
            self.assertEqual(api.runs_request_count, 1)
            self.assertEqual(api.workflow_dispatches, [])
            self.assertFalse(any(method == "POST" for method, _ in api.calls))
            self.assertEqual(api.statuses, [])
        with self.subTest(case="publisher_confirmation_after_dispatch"):
            api = self.RateLimitedRunsAPI(self.policy, fail_after_dispatch=True)
            sleeps = []
            result = publish_policy.dispatch_and_confirm_watchdog(
                api,
                self.policy,
                descriptor,
                sleep_fn=sleeps.append,
                max_attempts=2,
                allow_existing=False,
            )
            self.assertFalse(result["confirmed"])
            self.assertFalse(result["existing"])
            self.assertIsNone(result["run_id"])
            self.assertEqual(result["error"], "watchdog_runs_unreadable")
            self.assertEqual(sleeps, [2.0])
            self.assertEqual(api.runs_request_count, 2)
            self.assertEqual(len(api.workflow_dispatches), 1)
            self.assertEqual(api.statuses, [])
            self.assertFalse(
                any(status["state"] == "success" for status in api.statuses)
            )
        with self.subTest(case="chain_dispatch_rc1"):
            self.api = self.RateLimitedRunsAPI(self.policy, fail_after_dispatch=False)
            self.clock = FakeClock(self.start_now)
            _exception, inputs = self.seed(expires_in_seconds=6 * 3600, chunk=2)
            current = self.api.add_watchdog_run(
                inputs["pr_number"],
                inputs["head_sha"],
                inputs["watchdog_key"],
                1,
                run_id=8100,
                status="in_progress",
                conclusion=None,
            )
            env = {**self.env_for(inputs), "WATCHDOG_RUN_ID": str(current["id"])}
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                rc = break_glass_watchdog.main(
                    ["--mode", "dispatch", "--security-dir", str(SECURITY_DIR)],
                    client=self.api,
                    now_fn=self.clock.now_fn,
                    sleep_fn=lambda _seconds: None,
                    env=env,
                )
            self.assertEqual(rc, 1)
            payload = json.loads(stdout.getvalue())
            self.assertEqual(payload["action"], "dispatch_failed")
            self.assertFalse(payload["confirmed"])
            self.assertIn("next_chunk_lookup_failed", payload["error"])
            self.assertIn("rate limit", payload["error"].lower())
            self.assertEqual(self.api.runs_request_count, verify_attempts)
            self.assertEqual(self.api.workflow_dispatches, [])
            self.assertFalse(
                any(method == "POST" for method, _ in self.api.calls)
            )
            self.assertEqual(self.api.statuses, [])

    def test_rate_limit_during_watchdog_lookup_or_confirmation_fails_closed(self):
        _exception, inputs = self.seed(expires_in_seconds=6 * 3600)
        descriptor = {
            key: inputs[key]
            for key in ("pr_number", "head_sha", "expires_at", "watchdog_key", "chunk")
        }
        with self.subTest(case="pre_dispatch_active_lookup"):
            api = self.RateLimitedRunsAPI(self.policy, fail_after_dispatch=False)
            sleeps = []
            result = publish_policy.dispatch_and_confirm_watchdog(
                api, self.policy, descriptor, sleep_fn=sleeps.append, max_attempts=2
            )
            self.assertFalse(result["confirmed"])
            self.assertFalse(result["existing"])
            self.assertIsNone(result["run_id"])
            self.assertIn("active_lookup_failed", result["error"])
            self.assertIn("rate limit", result["error"].lower())
            self.assertEqual(sleeps, [2.0, 2.0])
            self.assertEqual(api.workflow_dispatches, [])
            self.assertFalse(any(method == "POST" for method, _ in api.calls))
            self.assertEqual(api.statuses, [])
        with self.subTest(case="pre_dispatch_snapshot"):
            api = self.RateLimitedRunsAPI(self.policy, fail_after_dispatch=False)
            sleeps = []
            result = publish_policy.dispatch_and_confirm_watchdog(
                api,
                self.policy,
                descriptor,
                sleep_fn=sleeps.append,
                max_attempts=2,
                allow_existing=False,
            )
            self.assertFalse(result["confirmed"])
            self.assertIsNone(result["run_id"])
            self.assertIn("existing_snapshot_failed", result["error"])
            self.assertIn("rate limit", result["error"].lower())
            self.assertEqual(sleeps, [])
            self.assertEqual(api.workflow_dispatches, [])
            self.assertFalse(any(method == "POST" for method, _ in api.calls))
            self.assertEqual(api.statuses, [])
        with self.subTest(case="post_dispatch_confirmation"):
            api = self.RateLimitedRunsAPI(self.policy, fail_after_dispatch=True)
            sleeps = []
            result = publish_policy.dispatch_and_confirm_watchdog(
                api,
                self.policy,
                descriptor,
                sleep_fn=sleeps.append,
                max_attempts=2,
                allow_existing=False,
            )
            self.assertFalse(result["confirmed"])
            self.assertFalse(result["existing"])
            self.assertIsNone(result["run_id"])
            self.assertEqual(result["error"], "watchdog_runs_unreadable")
            self.assertEqual(sleeps, [2.0])
            self.assertEqual(len(api.workflow_dispatches), 1)
            self.assertEqual(api.statuses, [])
            self.assertFalse(any(status["state"] == "success" for status in api.statuses))


if __name__ == "__main__":
    unittest.main()
