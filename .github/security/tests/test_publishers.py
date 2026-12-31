#!/usr/bin/env python3
"""Tests for fork PR resolution, stale-run guards and recurrent issue publication."""

from __future__ import annotations

import copy
import io
import json
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

SECURITY_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SECURITY_DIR))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import common  # noqa: E402
import publish_critical_issues  # noqa: E402
import publish_medium_issues  # noqa: E402
import publish_policy  # noqa: E402
from publisher_main_support import FakeGitHubAPI  # noqa: E402

REPO = "Nivek-AR/fleetsec-security-program"
HEAD_SHA = "a" * 40
NEW_SHA = "b" * 40


class ResolveClient:
    def __init__(self, pulls):
        self.repo = REPO
        self.pulls = pulls

    def paginate(self, path, max_pages=20):
        if path.startswith(f"/repos/{REPO}/pulls?state=open&base=main"):
            return self.pulls
        raise AssertionError(path)


class IssueStore:
    def __init__(self):
        self.lock = threading.Lock()
        self.issues = {}
        self.comments = {}
        self.next_number = 100
        self.pulls = {}

    def add_issue(self, title, body, labels, state="open"):
        with self.lock:
            number = self.next_number
            self.next_number += 1
            self.issues[number] = {
                "number": number,
                "title": title,
                "body": body,
                "labels": [{"name": label} for label in labels],
                "state": state,
                "pull_request": False,
            }
            self.comments[number] = []
            return copy.deepcopy(self.issues[number])


class FakeIssueClient:
    def __init__(self, store: IssueStore, repo: str = REPO):
        self.repo = repo
        self.store = store
        self.fail_on: str | None = None

    def request(self, method, path, payload=None, expected=(200,)):
        if self.fail_on and self.fail_on in f"{method} {path}":
            raise common.PipelineError(f"simulated API failure on {method} {path}")
        parsed = urlparse(path)
        p = parsed.path
        q = parse_qs(parsed.query)
        if method == "GET" and p.startswith(f"/repos/{self.repo}/labels/"):
            return {"name": unquote(p.rsplit("/", 1)[1])}
        if method == "POST" and p == f"/repos/{self.repo}/labels":
            return payload
        if method == "GET" and p == f"/repos/{self.repo}/issues":
            label = (q.get("labels") or [""])[0]
            per_page = max(1, int((q.get("per_page") or ["100"])[0]))
            page = max(1, int((q.get("page") or ["1"])[0]))
            with self.store.lock:
                items = []
                for issue in sorted(self.store.issues.values(), key=lambda item: int(item["number"])):
                    names = [str(x.get("name")) for x in issue.get("labels", [])]
                    if label in names and not issue.get("pull_request"):
                        items.append(copy.deepcopy(issue))
            start = (page - 1) * per_page
            time.sleep(0.005)
            return items[start : start + per_page]
        if method == "POST" and p == f"/repos/{self.repo}/issues":
            issue = self.store.add_issue(payload["title"], payload["body"], payload.get("labels", []))
            time.sleep(0.005)
            return issue
        if p.startswith(f"/repos/{self.repo}/issues/"):
            rest = p[len(f"/repos/{self.repo}/issues/") :]
            if rest.endswith("/comments") and method == "POST":
                number = int(rest.split("/", 1)[0])
                with self.store.lock:
                    if number not in self.store.issues:
                        raise common.PipelineError("issue missing")
                    comment = {"id": len(self.store.comments[number]) + 1, "body": payload["body"]}
                    self.store.comments[number].append(comment)
                    return comment
            if method == "PATCH":
                number = int(rest)
                with self.store.lock:
                    if number not in self.store.issues:
                        raise common.PipelineError("issue missing")
                    issue = self.store.issues[number]
                    issue.update(payload)
                    return copy.deepcopy(issue)
        if method == "GET" and p.startswith(f"/repos/{self.repo}/pulls/"):
            number = int(p.rsplit("/", 1)[1])
            pr = self.store.pulls.get(number)
            if not pr:
                raise common.PipelineError("pull request missing")
            return copy.deepcopy(pr)
        raise AssertionError(f"unexpected request {method} {path}")


def medium_finding(fid="zap:10038:GET:/api/v1/drivers/1", message="medium finding"):
    return {
        "id": fid,
        "scanner": "zap",
        "rule": "10038:Medium finding",
        "severity": "MEDIUM",
        "path": "GET /api/v1/drivers/1",
        "message": message,
    }


def critical_finding(fid="semgrep:rule:src/FleetSec.Api.Secure/Program.cs"):
    return {
        "id": fid,
        "scanner": "semgrep",
        "rule": "rule",
        "severity": "HIGH",
        "path": "src/FleetSec.Api.Secure/Program.cs",
        "message": "blocking finding",
    }


class ForkResolutionTests(unittest.TestCase):
    def setUp(self):
        self.policy = common.load_policy(SECURITY_DIR)
        self.run = {
            "event": "pull_request",
            "repository": {"full_name": REPO},
            "head_repository": {"full_name": "external-contributor/fleetsec-security-program"},
            "head_branch": "feature/fork-fix",
            "head_sha": HEAD_SHA,
            "pull_requests": [],
        }
        self.pr = {
            "number": 17,
            "state": "open",
            "base": {"ref": "main", "repo": {"full_name": REPO}},
            "head": {
                "ref": "feature/fork-fix",
                "sha": HEAD_SHA,
                "repo": {"full_name": "external-contributor/fleetsec-security-program"},
            },
        }

    def test_fork_run_resolves_single_matching_open_pr_without_pull_requests_payload(self):
        client = ResolveClient([self.pr])
        resolved = publish_policy.resolve_pull_request_for_run(client, self.policy, self.run)
        self.assertEqual(resolved["number"], 17)

    def test_zero_or_multiple_matches_fail_closed(self):
        client = ResolveClient([])
        with self.assertRaises(common.PipelineError) as ctx:
            publish_policy.resolve_pull_request_for_run(client, self.policy, self.run)
        self.assertIn("matched 0", str(ctx.exception))
        client = ResolveClient([self.pr, copy.deepcopy(self.pr)])
        with self.assertRaises(common.PipelineError) as ctx:
            publish_policy.resolve_pull_request_for_run(client, self.policy, self.run)
        self.assertIn("matched 2", str(ctx.exception))
        self.assertNotIn(HEAD_SHA, str(ctx.exception))

    def test_old_run_head_sha_is_stale(self):
        stale_pr = copy.deepcopy(self.pr)
        stale_pr["head"]["sha"] = NEW_SHA
        client = ResolveClient([stale_pr])
        with self.assertRaises(publish_policy.StaleRunError):
            publish_policy.resolve_pull_request_for_run(client, self.policy, self.run)


class RecurrentIssueTests(unittest.TestCase):
    def setUp(self):
        self.policy = common.load_policy(SECURITY_DIR)
        self.store = IssueStore()
        self.client = FakeIssueClient(self.store)
        self.tmp = tempfile.TemporaryDirectory()
        self.lock_path = Path(self.tmp.name) / "publisher.lock"
        self.client.store.pulls[42] = {"number": 42, "head": {"sha": HEAD_SHA}}

    def tearDown(self):
        self.tmp.cleanup()

    def medium(self, run_id=1, findings=None, lock_path=None):
        if findings is None:
            findings = [medium_finding()]
        return publish_medium_issues.publish_medium_findings(
            self.client, self.policy, run_id, HEAD_SHA, 42, findings, lock_path=lock_path or self.lock_path
        )

    def critical(self, run_id=1, blockers=None, lock_path=None):
        if blockers is None:
            blockers = [critical_finding()]
        return publish_critical_issues.publish_critical_issue(
            self.client, self.policy, run_id, HEAD_SHA, 42, blockers, lock_path=lock_path or self.lock_path
        )

    def test_medium_missing_then_open_then_closed_recurring_then_inactive(self):
        first = self.medium(run_id=1)
        self.assertEqual(first[0]["action"], "created")
        number = first[0]["number"]
        self.assertEqual(len(self.store.issues), 1)
        self.assertEqual(self.store.issues[number]["state"], "open")

        second = self.medium(run_id=2)
        self.assertEqual(second[0]["action"], "updated")
        self.assertEqual(len(self.store.issues), 1)
        self.assertIn("runs/2", self.store.issues[number]["body"])
        self.assertEqual(self.store.comments[number], [])

        with self.store.lock:
            self.store.issues[number]["state"] = "closed"
        reopened = self.medium(run_id=3)
        self.assertEqual(reopened[0]["action"], "reopened")
        self.assertEqual(self.store.issues[number]["state"], "open")
        self.assertIn("runs/3", self.store.issues[number]["body"])
        self.assertEqual(len(self.store.comments[number]), 1)
        self.assertIn("Reopened automatically", self.store.comments[number][0]["body"])
        self.assertNotIn("Bearer", self.store.comments[number][0]["body"])

        with self.store.lock:
            self.store.issues[number]["state"] = "closed"
        inactive = self.medium(run_id=4, findings=[])
        self.assertEqual(inactive, [])
        self.assertEqual(self.store.issues[number]["state"], "closed")
        self.assertEqual(len(self.store.comments[number]), 1)

    def test_critical_closed_recurring_reopens_and_inactive_does_not(self):
        first = self.critical(run_id=1)
        self.assertEqual(first["action"], "created")
        number = first["number"]
        with self.store.lock:
            self.store.issues[number]["state"] = "closed"
        reopened = self.critical(run_id=2)
        self.assertEqual(reopened["action"], "reopened")
        self.assertEqual(self.store.issues[number]["state"], "open")
        self.assertIn("runs/2", self.store.issues[number]["body"])
        self.assertEqual(len(self.store.comments[number]), 1)
        self.assertIn("CRITICAL", self.store.comments[number][0]["body"])

        with self.store.lock:
            self.store.issues[number]["state"] = "closed"
        self.assertIsNone(self.critical(run_id=3, blockers=[]))
        self.assertEqual(self.store.issues[number]["state"], "closed")
        self.assertEqual(len(self.store.comments[number]), 1)

    def test_concurrent_medium_publications_leave_single_open_updated_issue(self):
        errors: list[BaseException] = []

        def worker(run_id: int) -> None:
            try:
                client = FakeIssueClient(self.store)
                publish_medium_issues.publish_medium_findings(
                    client, self.policy, run_id, HEAD_SHA, 42, [medium_finding()], lock_path=self.lock_path
                )
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=worker, args=(run_id,)) for run_id in (10, 11)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=15)
        self.assertEqual(errors, [])
        self.assertEqual(len(self.store.issues), 1)
        issue = next(iter(self.store.issues.values()))
        self.assertEqual(issue["state"], "open")
        self.assertIn("fleetsec-security:medium:", issue["body"])

    def test_two_real_processes_leave_single_open_medium_issue(self):
        with tempfile.TemporaryDirectory() as tmp:
            store_dir = Path(tmp) / "store"
            lock_path = Path(tmp) / "publisher.lock"
            worker = Path(__file__).resolve().parent / "publisher_worker.py"
            procs = [
                subprocess.Popen(
                    [sys.executable, str(worker), str(store_dir), str(lock_path), str(run_id)],
                    cwd=str(SECURITY_DIR.parents[1]),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                for run_id in (20, 21)
            ]
            for proc in procs:
                stdout, stderr = proc.communicate(timeout=30)
                self.assertEqual(proc.returncode, 0, stdout + stderr)
            issue_files = list((store_dir / "issues").glob("*.json"))
            self.assertEqual(len(issue_files), 1)
            issue = json.loads(issue_files[0].read_text(encoding="utf-8"))
            self.assertEqual(issue["state"], "open")
            self.assertIn("fleetsec-security:medium:", issue["body"])
            self.assertTrue("runs/20" in issue["body"] or "runs/21" in issue["body"])
            comments = list((store_dir / "comments").glob("*.json"))
            self.assertEqual(len(comments), 1)
            self.assertEqual(json.loads(comments[0].read_text(encoding="utf-8")), [])

    def test_api_errors_propagate_and_are_not_success(self):
        self.client.fail_on = "POST /repos/"
        with self.assertRaises(common.PipelineError):
            self.medium()
        self.assertEqual(self.store.issues, {})
        self.client.fail_on = None

        created = self.medium()
        number = created[0]["number"]
        with self.store.lock:
            self.store.issues[number]["state"] = "closed"
        self.client.fail_on = "PATCH /repos/"
        with self.assertRaises(common.PipelineError):
            self.medium(run_id=2)
        self.assertEqual(self.store.issues[number]["state"], "closed")

    def test_medium_paginates_beyond_2000_issues_and_updates_matching_issue_on_last_page(self):
        for index in range(2050):
            self.store.add_issue(
                f"[SECURITY][MEDIUM] decoy {index}",
                f"decoy body {index}",
                ["security/medium"],
            )
        target = self.store.add_issue(
            "[SECURITY][MEDIUM] old title",
            "<!-- fleetsec-security:medium:zap:10038:GET:/api/v1/drivers/1 -->\nold body",
            ["security/medium"],
        )
        all_issues = publish_medium_issues.list_labeled_issues(self.client, "security/medium")
        self.assertEqual(len(all_issues), 2051)
        self.assertIn(target["number"], [issue["number"] for issue in all_issues])
        results = self.medium(run_id=77)
        self.assertEqual(results[0]["action"], "updated")
        self.assertEqual(results[0]["number"], target["number"])
        self.assertEqual(len(self.store.issues), 2051)
        self.assertIn("runs/77", self.store.issues[target["number"]]["body"])
        self.assertEqual(self.store.comments[target["number"]], [])

    def test_critical_paginates_beyond_2000_issues_and_updates_matching_issue_on_last_page(self):
        for index in range(2050):
            self.store.add_issue(
                f"[SECURITY][CRITICAL] decoy {index}",
                f"decoy body {index}",
                ["security/critical"],
            )
        target = self.store.add_issue(
            "[SECURITY][CRITICAL] old title",
            "<!-- fleetsec-security:critical:pr-42 -->\nold body",
            ["security/critical"],
        )
        result = self.critical(run_id=88)
        self.assertEqual(result["action"], "updated")
        self.assertEqual(result["number"], target["number"])
        self.assertEqual(len(self.store.issues), 2051)
        self.assertIn("runs/88", self.store.issues[target["number"]]["body"])
        self.assertEqual(self.store.comments[target["number"]], [])

    def test_stale_head_blocks_publication(self):
        with self.store.lock:
            self.store.pulls[42]["head"]["sha"] = NEW_SHA
        with self.assertRaises(publish_policy.StaleRunError):
            self.medium()
        self.assertEqual(self.store.issues, {})


class TrustedWorkflowEventTests(unittest.TestCase):
    def setUp(self):
        self.policy = common.load_policy(SECURITY_DIR)

    def test_manual_security_scan_dispatch_is_untrusted_and_not_processed(self):
        run = {
            "id": 42,
            "name": "Security Scan",
            "path": ".github/workflows/security-scan.yml",
            "repository": {"full_name": REPO},
            "event": "workflow_dispatch",
            "status": "completed",
            "head_sha": HEAD_SHA,
        }

        class RunClient:
            repo = REPO

            def __init__(self):
                self.calls = []

            def request(self, method, path, payload=None, expected=(200,)):
                self.calls.append((method, path))
                if method == "GET" and path == f"/repos/{REPO}/actions/runs/42":
                    return copy.deepcopy(run)
                raise AssertionError(f"unexpected request {method} {path}")

        client = RunClient()
        with self.assertRaisesRegex(common.PipelineError, "untrusted workflow event"):
            publish_policy.verify_run(client, self.policy, 42)
        self.assertEqual(client.calls, [("GET", f"/repos/{REPO}/actions/runs/42")])
        for processor in (
            publish_medium_issues.process_medium_run,
            publish_critical_issues.process_critical_run,
        ):
            proc_client = RunClient()
            with self.assertRaisesRegex(common.PipelineError, "untrusted workflow event"):
                processor(proc_client, self.policy, 42, SECURITY_DIR)
            self.assertEqual(proc_client.calls, [("GET", f"/repos/{REPO}/actions/runs/42")])
        self.assertNotIn("workflow_dispatch", self.policy["trusted_workflow"]["allowed_events"])


class PublisherFailureDescriptionTests(unittest.TestCase):
    def setUp(self):
        self.policy = common.load_policy(SECURITY_DIR)
        self.client = FakeGitHubAPI(self.policy)

    def test_duplicate_finding_id_blocks_with_sanitized_cause(self):
        sha = HEAD_SHA
        run_id = 1001
        self.client.add_pr(42, sha)
        self.client.register_scan_run(run_id, sha)
        artifact_id = next(
            artifact["id"]
            for artifact in self.client.artifacts[run_id]
            if artifact["name"] == "trivy-image-report"
        )
        report = common.extract_report_from_zip(self.client.artifact_zips[artifact_id], "report.json")
        finding = common.make_finding(
            scanner="trivy-image",
            rule="CVE-2026-0001",
            severity="HIGH",
            path="image",
            message="duplicate finding",
        )
        report["findings"] = [finding, dict(finding)]
        report["blocking"] = []
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("report.json", json.dumps(report))
        self.client.artifact_zips[artifact_id] = buffer.getvalue()

        state, description, _url = publish_policy.evaluate_commit_decision(
            self.client, self.policy, run_id, sha, security_dir=SECURITY_DIR
        )
        self.assertEqual(state, "failure")
        self.assertIn("blocked:", description)
        self.assertIn("duplicate finding id", description)
        self.assertIn(finding["id"], description)


if __name__ == "__main__":
    unittest.main()
