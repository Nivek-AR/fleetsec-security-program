#!/usr/bin/env python3
"""Unit tests for the port-variable Checkov result validation."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

SECURITY_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SECURITY_DIR))

import check_port_variable_checkov as validator  # noqa: E402

VALID_RAW = json.dumps(
    {
        "check_type": "terraform",
        "results": {"failed_checks": []},
        "summary": {
            "passed": 2,
            "failed": 0,
            "skipped": 0,
            "parsing_errors": 0,
            "resource_count": 1,
            "checkov_version": "3.4.17",
        },
    }
)


class PortVariableCheckovValidationTests(unittest.TestCase):
    def test_valid_result_keeps_real_code_and_complete_output(self) -> None:
        evidence = validator.validate_result(0, VALID_RAW, "stderr line")
        self.assertEqual(evidence["errors"], [])
        self.assertEqual(evidence["returncode"], 0)
        self.assertEqual(evidence["failed_checks"], [])
        self.assertEqual(evidence["raw_output"], VALID_RAW)
        self.assertEqual(evidence["stderr"], "stderr line")
        self.assertEqual(evidence["summary"]["resource_count"], 1)

    def test_nonzero_real_exit_code_fails_even_with_empty_failed_checks(self) -> None:
        evidence = validator.validate_result(1, VALID_RAW)
        self.assertTrue(any("real code 1" in error for error in evidence["errors"]))

    def test_invalid_json_fails(self) -> None:
        evidence = validator.validate_result(0, "{not json")
        self.assertTrue(any("not valid JSON" in error for error in evidence["errors"]))

    def test_incomplete_json_fails(self) -> None:
        evidence = validator.validate_result(0, json.dumps({"results": {}}))
        self.assertTrue(any("failed_checks missing" in error for error in evidence["errors"]))
        self.assertTrue(any("summary missing" in error for error in evidence["errors"]))

    def test_resource_count_zero_and_parsing_errors_fail(self) -> None:
        raw = json.dumps(
            {
                "results": {"failed_checks": []},
                "summary": {
                    "passed": 0,
                    "failed": 0,
                    "skipped": 0,
                    "parsing_errors": 1,
                    "resource_count": 0,
                },
            }
        )
        evidence = validator.validate_result(0, raw)
        self.assertTrue(any("resource_count must be > 0" in error for error in evidence["errors"]))
        self.assertTrue(any("parsing errors" in error for error in evidence["errors"]))

    def test_failed_checks_and_incoherent_summary_fail(self) -> None:
        raw = json.dumps(
            {
                "results": {"failed_checks": [{"check_id": "CKV_AWS_24"}]},
                "summary": {
                    "passed": 1,
                    "failed": 0,
                    "skipped": 0,
                    "parsing_errors": 0,
                    "resource_count": 1,
                },
            }
        )
        evidence = validator.validate_result(0, raw)
        self.assertTrue(any("failed_checks=1" in error for error in evidence["errors"]))
        self.assertIn("CKV_AWS_24", evidence["failed_checks"])


if __name__ == "__main__":
    unittest.main()
