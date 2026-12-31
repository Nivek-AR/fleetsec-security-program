#!/usr/bin/env python3
"""Unit tests for the recursive Python static analysis gate."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

SECURITY_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SECURITY_DIR))

import common  # noqa: E402
import evaluate_core  # noqa: E402
import run_python_static  # noqa: E402


class StaticAnalysisTests(unittest.TestCase):
    def _prepare_repo(self, tmp: str) -> Path:
        repo = Path(tmp)
        security_dir = repo / ".github/security"
        security_dir.mkdir(parents=True)
        (security_dir / "policy.json").write_text((SECURITY_DIR / "policy.json").read_text(encoding="utf-8"), encoding="utf-8")
        return security_dir

    def test_undefined_name_in_security_code_is_blocking(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            security_dir = self._prepare_repo(tmp)
            bad = security_dir / "bad_module.py"
            bad.write_text("VALUE = undefined_security_name\n", encoding="utf-8")
            report = run_python_static.evaluate(repo, security_dir)
            self.assertTrue(report["blocking"])
            self.assertTrue(any("F821" in finding["rule"] for finding in report["findings"]))
            self.assertTrue(any("import failed" in finding["message"] for finding in report["findings"]))

    def test_syntax_error_in_scripts_is_blocking(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            security_dir = self._prepare_repo(tmp)
            bad = repo / "scripts/broken.py"
            bad.parent.mkdir(parents=True)
            bad.write_text("def broken(:\n    pass\n", encoding="utf-8")
            report = run_python_static.evaluate(repo, security_dir)
            self.assertTrue(report["blocking"])
            self.assertTrue(any("syntax" in finding["rule"] for finding in report["findings"]))

    def test_unused_local_variable_is_blocking_via_f841(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            security_dir = self._prepare_repo(tmp)
            bad = repo / "scripts/unused_local.py"
            bad.parent.mkdir(parents=True)
            bad.write_text("def build():\n    leftover = 1\n    return 0\n", encoding="utf-8")
            report = run_python_static.evaluate(repo, security_dir)
            self.assertTrue(report["blocking"])
            self.assertTrue(any("F841" in finding["rule"] for finding in report["findings"]))
            self.assertIn("F841", report["metadata"]["ruff_rules"])

    def test_same_line_ruff_diagnostics_get_distinct_ids_and_pass_trusted_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            security_dir = self._prepare_repo(tmp)
            bad = repo / "scripts/same_line_undefined.py"
            bad.parent.mkdir(parents=True)
            bad.write_text("VALUE = first_undefined + second_undefined\n", encoding="utf-8")
            report = run_python_static.evaluate(repo, security_dir)
            f821_findings = [finding for finding in report["findings"] if finding["rule"].startswith("F821:")]
            self.assertEqual(len(f821_findings), 2)
            ids = [finding["id"] for finding in f821_findings]
            self.assertEqual(len(set(ids)), 2)
            rules = sorted(finding["rule"] for finding in f821_findings)
            self.assertTrue(all(rule.startswith("F821:1:") for rule in rules), rules)
            self.assertNotEqual(rules[0], rules[1])
            policy = common.load_policy(security_dir)
            job_policy = next(job for job in policy["required_jobs"] if job["tool"] == "python-static")
            validated = evaluate_core.validate_trusted_report(
                job_policy, report, "", policy, security_dir=security_dir
            )
            self.assertIs(validated, report)


if __name__ == "__main__":
    unittest.main()
