#!/usr/bin/env python3
"""Tests: trusted_config exports base security files and selects gate_policy.py from the base when it exists.

The workflow, trusted_config.py, terraform_gate.py and a missing base gate_policy.py still run from the PR
head (R-07, tracked in B4-05); these tests do not claim a technical self-approval guarantee."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SECURITY_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SECURITY_DIR))

import trusted_config  # noqa: E402


def git(repo: Path, *args: str) -> str:
    proc = subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, timeout=60)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr)
    return proc.stdout.strip()


class TrustedConfigExtractionTests(unittest.TestCase):
    def write(self, repo: Path, rel: str, content: str) -> None:
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")

    def commit(self, repo: Path, message: str) -> str:
        git(repo, "add", "-A")
        git(repo, "-c", "user.email=t@example.test", "-c", "user.name=t", "commit", "-q", "-m", message)
        return git(repo, "rev-parse", "HEAD")

    def test_pull_request_export_copies_base_security_files_not_head_tampering(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-q")
            base_files = {
                ".github/security/policy.json": json.dumps({"terraform_gate": {"version": "terraform-gate-1"}}),
                ".github/security/terraform_gate.py": 'add("SG_OPEN_WORLD", path, "open")\n',
                ".github/security/terraform_gate_fixtures.py": "def build_plan(variant):\n    return {}\n",
                ".github/security/fixtures/terraform-gate/manifest.json": json.dumps(
                    {"variants": [{"name": "sg-open", "expect": "fail", "expected_rules": ["SG_OPEN_WORLD"]}]}
                ),
                ".github/security/fixtures/terraform/unsafe-22.tf": "resource \"x\" \"y\" {}\n",
                ".github/security/run_checkov.py": "CHECKS = ['CKV_AWS_24']\n",
                ".github/security/evaluate_core.py": "def validate_trusted_report():\n    return True\n",
            }
            for rel, content in base_files.items():
                self.write(repo, rel, content)
            self.write(repo, ".github/workflows/security-scan.yml", "name: Security Scan\n")
            base = self.commit(repo, "base")

            # Head of a PR that deletes or weakens gate rules, deletes a negative fixture, changes the
            # Checkov policy and evaluator code, and modifies the scanner workflow.
            self.write(repo, ".github/security/terraform_gate.py", "# gate rules removed\n")
            self.write(repo, ".github/security/fixtures/terraform/unsafe-22.tf", "# fixture deleted\n")
            self.write(repo, ".github/security/fixtures/terraform-gate/manifest.json", json.dumps({"variants": []}))
            self.write(repo, ".github/security/run_checkov.py", "CHECKS = []\n")
            self.write(
                repo,
                ".github/security/policy.json",
                json.dumps({"checkov": {"fixture_checks": [], "unsafe_fixtures": []}}),
            )
            self.write(repo, ".github/security/evaluate_core.py", "def validate_trusted_report():\n    return True\n# tampered\n")
            self.write(repo, ".github/workflows/security-scan.yml", "name: tampered\n")
            head = self.commit(repo, "head tampering")
            self.assertNotEqual(base, head)

            env = {
                **{k: v for k, v in os.environ.items() if k not in ("BASE_SHA", "GITHUB_BASE_SHA", "GITHUB_SHA")},
                "GITHUB_EVENT_NAME": "pull_request",
                "GITHUB_BASE_SHA": base,
                "GITHUB_SHA": head,
            }
            proc = subprocess.run(
                [sys.executable, str(trusted_config.__file__), "--repo-root", str(repo), "--dest", ".security-config"],
                cwd=repo,
                capture_output=True,
                text=True,
                env=env,
                timeout=120,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            dest = repo / ".security-config"
            for rel, content in base_files.items():
                self.assertEqual((dest / rel).read_text(encoding="utf-8"), content, rel)
            self.assertTrue((dest / "config_source.txt").read_text(encoding="utf-8").startswith(f"base:{base}"))
            self.assertNotIn("tampered", (dest / ".github/workflows/security-scan.yml").read_text(encoding="utf-8")
                             if (dest / ".github/workflows/security-scan.yml").is_file() else "")

    def test_workflows_are_not_part_of_the_trusted_scan_configuration(self) -> None:
        self.assertNotIn(".github/workflows", trusted_config.TRUSTED_PATHS)
        self.assertIn(".github/security", trusted_config.TRUSTED_PATHS)

    def test_head_modified_gate_policy_does_not_replace_base_gate_policy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-q")
            base_files = {
                ".github/security/policy.json": json.dumps({"terraform_gate": {"version": "terraform-gate-1"}}),
                ".github/security/gate_policy.py": "# base gate policy tool\n",
                ".github/security/terraform_gate.py": "# base gate\n",
            }
            for rel, content in base_files.items():
                self.write(repo, rel, content)
            base = self.commit(repo, "base")
            self.write(repo, ".github/security/gate_policy.py", "# tampered head gate policy tool\n")
            head = self.commit(repo, "head tampering")
            env = {
                **{k: v for k, v in os.environ.items() if k not in ("BASE_SHA", "GITHUB_BASE_SHA", "GITHUB_SHA")},
                "GITHUB_EVENT_NAME": "pull_request",
                "GITHUB_BASE_SHA": base,
                "GITHUB_SHA": head,
            }
            proc = subprocess.run(
                [sys.executable, str(trusted_config.__file__), "--repo-root", str(repo), "--dest", ".security-config"],
                cwd=repo,
                capture_output=True,
                text=True,
                env=env,
                timeout=120,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            selection = json.loads((repo / ".security-config" / "gate_policy_selection.json").read_text(encoding="utf-8"))
            self.assertEqual(selection["gate_policy_source"], "base")
            self.assertEqual(selection["script"], ".security-config/.github/security/gate_policy.py")
            self.assertEqual(
                (repo / ".security-config" / ".github" / "security" / "gate_policy.py").read_text(encoding="utf-8"),
                base_files[".github/security/gate_policy.py"],
            )
            self.assertEqual(
                (repo / ".github" / "security" / "gate_policy.py").read_text(encoding="utf-8"),
                "# tampered head gate policy tool\n",
            )

    def test_gate_policy_is_head_bootstrap_only_when_base_lacks_gate_policy(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-q")
            self.write(repo, ".github/security/policy.json", json.dumps({"terraform_gate": {"version": "terraform-gate-1"}}))
            base = self.commit(repo, "base")
            self.write(repo, ".github/security/gate_policy.py", "# head bootstrap gate policy tool\n")
            head = self.commit(repo, "head bootstrap")
            env = {
                **{k: v for k, v in os.environ.items() if k not in ("BASE_SHA", "GITHUB_BASE_SHA", "GITHUB_SHA")},
                "GITHUB_EVENT_NAME": "pull_request",
                "GITHUB_BASE_SHA": base,
                "GITHUB_SHA": head,
            }
            proc = subprocess.run(
                [sys.executable, str(trusted_config.__file__), "--repo-root", str(repo), "--dest", ".security-config"],
                cwd=repo,
                capture_output=True,
                text=True,
                env=env,
                timeout=120,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            selection = json.loads((repo / ".security-config" / "gate_policy_selection.json").read_text(encoding="utf-8"))
            self.assertEqual(selection["gate_policy_source"], "head-bootstrap")
            self.assertEqual(selection["script"], ".github/security/gate_policy.py")

    def test_non_pull_request_event_uses_commit_sha_not_worktree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git(repo, "init", "-q")
            self.write(repo, ".github/security/policy.json", json.dumps({"terraform_gate": {"version": "v1"}}))
            committed = self.commit(repo, "committed")
            self.write(repo, ".github/security/policy.json", json.dumps({"terraform_gate": {"version": "dirty"}}))
            env = {
                **{k: v for k, v in os.environ.items() if k not in ("BASE_SHA", "GITHUB_BASE_SHA", "GITHUB_SHA")},
                "GITHUB_EVENT_NAME": "push",
                "GITHUB_SHA": committed,
            }
            proc = subprocess.run(
                [sys.executable, str(trusted_config.__file__), "--repo-root", str(repo), "--dest", ".security-config"],
                cwd=repo,
                capture_output=True,
                text=True,
                env=env,
                timeout=120,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            dest = repo / ".security-config"
            self.assertEqual(
                (dest / ".github/security/policy.json").read_text(encoding="utf-8"),
                json.dumps({"terraform_gate": {"version": "v1"}}),
            )


if __name__ == "__main__":
    unittest.main()
