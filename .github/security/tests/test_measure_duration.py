#!/usr/bin/env python3
"""Tests for measure_duration strict scan -> publisher -> status correlation."""

from __future__ import annotations

import contextlib
import io
import sys
import unittest
from pathlib import Path
from unittest import mock

SECURITY_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SECURITY_DIR))

import measure_duration  # noqa: E402

REPO = "Nivek-AR/fleetsec-security-program"
HEAD = "a" * 40
OTHER_HEAD = "b" * 40
BRANCH = "feature/x"
BRANCH_QUOTED = "feature%2Fx"
SCAN_ID = 1000
PUBLISHER_ID = 2000
STATUS_ID = 3000
SCAN_URL = f"https://github.com/{REPO}/actions/runs/{SCAN_ID}"


class FakeClient:
    def __init__(self):
        self.repo = REPO
        self.responses: dict[tuple[str, str], object] = {}
        self.calls: list[tuple[str, str]] = []

    def request(self, method: str, path: str, payload=None, expected=(200,)):
        self.calls.append((method, path))
        key = (method, path)
        if key not in self.responses:
            raise AssertionError(f"unexpected request {method} {path}")
        value = self.responses[key]
        if isinstance(value, Exception):
            raise value
        return value

    def paginate(self, path: str, max_pages: int = 20):
        self.calls.append(("GET", path))
        items: list = []
        for page in range(1, max_pages + 1):
            sep = "&" if "?" in path else "?"
            batch = self.request("GET", f"{path}{sep}per_page=100&page={page}")
            if not isinstance(batch, list):
                raise AssertionError("not a list")
            items.extend(batch)
            if len(batch) < 100:
                break
        return items


def scan_run(run_id=SCAN_ID, sha=HEAD, created="2026-12-28T15:22:32Z", updated="2026-12-28T15:24:38Z", event="pull_request", branch=BRANCH, status="completed", name="Security Scan", path=".github/workflows/security-scan.yml"):
    return {
        "id": run_id,
        "name": name,
        "path": path,
        "event": event,
        "head_sha": sha,
        "head_branch": branch,
        "status": status,
        "conclusion": "success",
        "created_at": created,
        "updated_at": updated,
    }


def publisher_run(run_id=PUBLISHER_ID, created="2026-12-28T15:24:40Z", updated="2026-12-28T15:25:33Z", status="completed", name="Security Policy Publisher", path=".github/workflows/security-policy.yml", event="workflow_run"):
    return {
        "id": run_id,
        "name": name,
        "path": path,
        "event": event,
        "head_sha": "c" * 40,
        "head_branch": "main",
        "status": status,
        "conclusion": "success",
        "created_at": created,
        "updated_at": updated,
    }


def status_record(status_id=STATUS_ID, target=SCAN_URL, created="2026-12-28T15:25:29Z", state="success", context="security-policy"):
    return {
        "id": status_id,
        "context": context,
        "state": state,
        "target_url": target,
        "created_at": created,
        "updated_at": created,
        "description": "security gate passed",
    }


def scan_jobs():
    return [
        {"name": "build-and-test", "conclusion": "success", "started_at": "2026-12-28T15:22:40Z", "completed_at": "2026-12-28T15:23:40Z"},
        {"name": "policy-evaluator", "conclusion": "success", "started_at": "2026-12-28T15:24:24Z", "completed_at": "2026-12-28T15:24:38Z"},
    ]


def publisher_jobs(started="2026-12-28T15:25:24Z", completed="2026-12-28T15:25:32Z"):
    return [
        {"id": 91, "name": "evaluate", "conclusion": "success", "started_at": "2026-12-28T15:24:58Z", "completed_at": "2026-12-28T15:25:17Z"},
        {"id": 92, "name": "publish-status", "conclusion": "success", "started_at": started, "completed_at": completed},
    ]


def make_client():
    c = FakeClient()
    c.responses[("GET", f"/repos/{REPO}/pulls/39")] = {
        "number": 39,
        "head": {"sha": HEAD, "ref": BRANCH},
        "base": {"sha": "d" * 40, "ref": "main"},
    }
    c.responses[("GET", f"/repos/{REPO}/actions/runs?event=pull_request&branch={BRANCH_QUOTED}&per_page=100")] = {
        "total_count": 2,
        "workflow_runs": [
            scan_run(run_id=9999, sha=OTHER_HEAD, created="2026-12-28T15:30:00Z", updated="2026-12-28T15:32:00Z"),
            scan_run(),
        ],
    }
    c.responses[("GET", f"/repos/{REPO}/commits/{HEAD}/statuses?per_page=100&page=1")] = [
        status_record(status_id=2999, target=f"https://github.com/{REPO}/actions/runs/9999", created="2026-12-28T15:31:00Z"),
        status_record(),
    ]
    c.responses[("GET", f"/repos/{REPO}/actions/runs/{SCAN_ID}/jobs?per_page=100")] = {"jobs": scan_jobs()}
    c.responses[("GET", f"/repos/{REPO}/actions/runs?event=workflow_run&per_page=100&page=1")] = {
        "total_count": 3,
        "workflow_runs": [
            publisher_run(run_id=1500, created="2026-12-28T15:20:00Z", updated="2026-12-28T15:21:00Z"),
            publisher_run(),
            {
                **publisher_run(run_id=2500),
                "name": "Security Medium Issues Publisher",
                "path": ".github/workflows/security-medium-issues.yml",
            },
        ],
    }
    c.responses[("GET", f"/repos/{REPO}/actions/runs/{PUBLISHER_ID}/jobs?per_page=100")] = {"jobs": publisher_jobs()}
    return c


class MeasureDurationCorrelationTests(unittest.TestCase):
    def test_correlates_scan_publisher_and_status_on_same_pr_head(self):
        c = make_client()
        result = measure_duration.measure(c, 39, "test")
        self.assertEqual(result["pr"], 39)
        self.assertEqual(result["head_sha"], HEAD)
        self.assertEqual(result["scan_run_id"], SCAN_ID)
        self.assertEqual(result["run_id"], SCAN_ID)
        self.assertEqual(result["publisher_run_id"], PUBLISHER_ID)
        self.assertEqual(result["publisher_job_id"], 92)
        self.assertEqual(result["security_policy_status_id"], STATUS_ID)
        self.assertEqual(result["security_policy_published_at"], "2026-12-28T15:25:29Z")
        self.assertEqual(result["security_policy_state"], "success")
        self.assertEqual(result["duration_seconds"], 177.0)
        self.assertEqual(result["duration_minutes"], 2.95)
        self.assertEqual([j["name"] for j in result["jobs"]], ["build-and-test", "policy-evaluator"])
        self.assertEqual(result["publisher_jobs"][1]["name"], "publish-status")

    def test_fails_when_no_scan_matches_pr_head_sha(self):
        c = make_client()
        c.responses[("GET", f"/repos/{REPO}/actions/runs?event=pull_request&branch={BRANCH_QUOTED}&per_page=100")] = {
            "total_count": 1,
            "workflow_runs": [scan_run(run_id=9999, sha=OTHER_HEAD)],
        }
        with self.assertRaises(measure_duration.MeasurementError) as ctx:
            measure_duration.measure(c, 39, "test")
        self.assertIn("head_sha", str(ctx.exception))

    def test_fails_when_status_target_url_does_not_correlate_to_scan_run(self):
        c = make_client()
        c.responses[("GET", f"/repos/{REPO}/commits/{HEAD}/statuses?per_page=100&page=1")] = [
            status_record(status_id=2999, target=f"https://github.com/{REPO}/actions/runs/9999"),
        ]
        with self.assertRaises(measure_duration.MeasurementError) as ctx:
            measure_duration.measure(c, 39, "test")
        self.assertIn("security-policy", str(ctx.exception))

    def test_fails_when_no_publisher_run_contains_status_publication_window(self):
        c = make_client()
        c.responses[("GET", f"/repos/{REPO}/actions/runs/{PUBLISHER_ID}/jobs?per_page=100")] = {
            "jobs": publisher_jobs(started="2026-12-28T15:26:00Z", completed="2026-12-28T15:26:10Z")
        }
        with self.assertRaises(measure_duration.MeasurementError) as ctx:
            measure_duration.measure(c, 39, "test")
        self.assertIn("publisher", str(ctx.exception).lower())

    def test_fails_when_publisher_run_precedes_scan_completion(self):
        c = make_client()
        c.responses[("GET", f"/repos/{REPO}/actions/runs?event=workflow_run&per_page=100&page=1")] = {
            "total_count": 1,
            "workflow_runs": [publisher_run(created="2026-12-28T15:24:00Z", updated="2026-12-28T15:25:33Z")],
        }
        with self.assertRaises(measure_duration.MeasurementError) as ctx:
            measure_duration.measure(c, 39, "test")
        self.assertIn("publisher", str(ctx.exception).lower())

    def test_fails_on_ambiguous_publisher_run_correlation(self):
        c = make_client()
        c.responses[("GET", f"/repos/{REPO}/actions/runs?event=workflow_run&per_page=100&page=1")] = {
            "total_count": 2,
            "workflow_runs": [publisher_run(run_id=2000), publisher_run(run_id=2001)],
        }
        c.responses[("GET", f"/repos/{REPO}/actions/runs/2001/jobs?per_page=100")] = {"jobs": publisher_jobs()}
        with self.assertRaises(measure_duration.MeasurementError) as ctx:
            measure_duration.measure(c, 39, "test")
        self.assertIn("ambiguous", str(ctx.exception).lower())

    def test_fails_on_status_before_scan_start_or_invalid_duration(self):
        c = make_client()
        c.responses[("GET", f"/repos/{REPO}/commits/{HEAD}/statuses?per_page=100&page=1")] = [
            status_record(created="2026-12-28T15:20:00Z")
        ]
        with self.assertRaises(measure_duration.MeasurementError):
            measure_duration.measure(c, 39, "test")

    def test_main_reports_correlation_error_and_nonzero_exit(self):
        with mock.patch.object(measure_duration, "GitHubClient") as client_cls:
            client_cls.return_value = make_client()
            client_cls.return_value.responses[("GET", f"/repos/{REPO}/pulls/39")] = {
                "number": 39,
                "head": {"sha": HEAD, "ref": BRANCH},
            }
            client_cls.return_value.responses[("GET", f"/repos/{REPO}/actions/runs?event=pull_request&branch={BRANCH_QUOTED}&per_page=100")] = {
                "total_count": 0,
                "workflow_runs": [],
            }
            with mock.patch.object(sys, "argv", ["measure_duration.py", "--pr", "39", "--label", "x"]):
                stderr = io.StringIO()
                stdout = io.StringIO()
                with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(stdout):
                    rc = measure_duration.main()
        self.assertEqual(rc, 1)
        self.assertIn("Security Scan", stderr.getvalue())
        self.assertEqual(stdout.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
