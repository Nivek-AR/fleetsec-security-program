#!/usr/bin/env python3
"""Unit tests for break-glass validation with a deterministic fake GitHub client."""

from __future__ import annotations

import sys
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

SECURITY_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = SECURITY_DIR.parents[1]
sys.path.insert(0, str(SECURITY_DIR))

import common  # noqa: E402
import evaluate_core  # noqa: E402
import publish_policy  # noqa: E402


class FakeGitHub:
    def __init__(self, policy):
        self.repo = "Nivek-AR/fleetsec-security-program"
        self.policy = policy
        self.files = [{"filename": "src/FleetSec.Api.Secure/Program.cs"}]
        self.reviews = []
        self.issue = {}
        self.users = {a["login"]: {"login": a["login"], "id": a["id"]} for a in policy["break_glass"]["approvers"]}
        self.permissions = {a["login"]: {"permission": "write"} for a in policy["break_glass"]["approvers"]}

    def request(self, method, path, payload=None, expected=(200,)):
        parsed = urlparse(path)
        p = parsed.path
        if p.startswith("/users/"):
            login = p.split("/users/", 1)[1]
            return self.users.get(login)
        if "/collaborators/" in p and p.endswith("/permission"):
            login = p.split("/collaborators/", 1)[1].rsplit("/permission", 1)[0]
            return self.permissions.get(login)
        if p.startswith("/repos/") and "/issues/" in p:
            return self.issue
        raise AssertionError(f"unexpected request {method} {path}")

    def paginate(self, path, max_pages=20):
        if path.endswith("/files"):
            return self.files
        if path.endswith("/reviews"):
            return self.reviews
        raise AssertionError(f"unexpected paginate {path}")


class BreakGlassValidationTests(unittest.TestCase):
    def setUp(self):
        self.policy = common.load_policy(SECURITY_DIR)
        self.client = FakeGitHub(self.policy)
        self.rules = evaluate_core.parse_codeowners((REPO_ROOT / ".github/CODEOWNERS").read_text(encoding="utf-8"))
        self.now = datetime(2026, 12, 27, 12, 0, 0, tzinfo=timezone.utc)
        self.head = "a" * 40
        self.pr = {
            "number": 42,
            "user": {"login": "Nivek-AR", "id": 131178039},
            "head": {"sha": self.head, "repo": {"full_name": self.client.repo}},
        }
        self.blockers = ["semgrep:fleetsec-csharp-sql-concat:src/FleetSec.Api.Secure/Program.cs"]
        self.exception = {
            "schema": "fleetsec.break-glass.v1",
            "pull_request": 42,
            "created_at": "2026-12-27T10:00:00Z",
            "expires_at": "2026-12-28T00:00:00Z",
            "critical_issue": 77,
            "authorized_findings": list(self.blockers),
            "reason": "Hotfix window",
            "risk_acceptance": "Compensating control approved",
        }
        self.client.issue = {
            "number": 77,
            "state": "open",
            "labels": [{"name": "security/critical"}],
            "body": (
                "<!-- fleetsec-security:critical:pr-42 -->\n"
                "<!-- fleetsec-security:findings:[\"semgrep:fleetsec-csharp-sql-concat:src/FleetSec.Api.Secure/Program.cs\"] -->\n"
                "PR #42"
            ),
        }
        for approver in self.policy["break_glass"]["approvers"]:
            self.client.reviews.append(
                {
                    "id": 1000 + approver["id"],
                    "state": "APPROVED",
                    "commit_id": self.head,
                    "submitted_at": "2026-12-27T11:00:00Z",
                    "user": {"login": approver["login"], "id": approver["id"]},
                }
            )

    def validate(self):
        return publish_policy.validate_exception(
            self.client, self.policy, self.pr, self.blockers, self.exception, self.rules, self.now
        )

    def test_valid_break_glass_passes_fail_closed_validator(self):
        self.assertEqual(self.validate(), [])

    def test_missing_finding_fails(self):
        self.exception["authorized_findings"] = []
        self.assertTrue(self.validate())

    def test_extra_finding_fails(self):
        self.exception["authorized_findings"].append("zap:1:GET:/x")
        self.assertTrue(self.validate())

    def test_expired_exception_fails(self):
        self.exception["expires_at"] = "2026-12-27T11:00:00Z"
        self.assertTrue(self.validate())

    def test_lifetime_over_24h_fails(self):
        self.exception["expires_at"] = "2026-12-28T10:01:00Z"
        self.assertTrue(self.validate())

    def test_one_approval_fails(self):
        self.client.reviews = self.client.reviews[:1]
        self.assertTrue(self.validate())

    def test_stale_approval_commit_fails(self):
        self.client.reviews[0]["commit_id"] = "b" * 40
        self.assertTrue(self.validate())

    def test_later_changes_requested_invalidates_approval(self):
        approver = self.policy["break_glass"]["approvers"][0]
        self.client.reviews.append(
            {
                "id": 9999,
                "state": "CHANGES_REQUESTED",
                "commit_id": self.head,
                "submitted_at": "2026-12-27T11:30:00Z",
                "user": {"login": approver["login"], "id": approver["id"]},
            }
        )
        self.assertTrue(self.validate())

    def test_comment_after_approval_keeps_approval(self):
        approver = self.policy["break_glass"]["approvers"][0]
        self.client.reviews.append(
            {
                "id": 9998,
                "state": "COMMENTED",
                "commit_id": self.head,
                "submitted_at": "2026-12-27T11:30:00Z",
                "user": {"login": approver["login"], "id": approver["id"]},
            }
        )
        self.assertEqual(self.validate(), [])

    def test_dismissed_after_approval_invalidates_approval(self):
        approver = self.policy["break_glass"]["approvers"][0]
        self.client.reviews.append(
            {
                "id": 9997,
                "state": "DISMISSED",
                "commit_id": self.head,
                "submitted_at": "2026-12-27T11:30:00Z",
                "user": {"login": approver["login"], "id": approver["id"]},
            }
        )
        self.assertTrue(self.validate())

    def test_closed_critical_issue_fails(self):
        self.client.issue["state"] = "closed"
        self.assertTrue(self.validate())

    def test_issue_not_covering_findings_fails(self):
        self.client.issue["body"] = "<!-- fleetsec-security:critical:pr-42 -->\n<!-- fleetsec-security:findings:[] -->"
        self.assertTrue(self.validate())

    def test_pr_author_cannot_approve(self):
        approver = self.policy["break_glass"]["approvers"][0]
        self.pr["user"] = {"login": approver["login"], "id": approver["id"]}
        self.assertTrue(self.validate())

    def test_fork_cannot_use_break_glass(self):
        self.pr["head"]["repo"]["full_name"] = "fork/fleetsec"
        self.assertTrue(self.validate())

    def test_approver_without_write_access_fails(self):
        approver = self.policy["break_glass"]["approvers"][0]["login"]
        self.client.permissions[approver] = {"permission": "read"}
        self.assertTrue(self.validate())


if __name__ == "__main__":
    unittest.main()
