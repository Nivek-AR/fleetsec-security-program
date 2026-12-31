#!/usr/bin/env python3
"""Unit tests for the shared structured log event counter in poc/common.py."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO_ROOT))

from poc.common import count_log_events  # noqa: E402


class CountLogEventsTests(unittest.TestCase):
    def test_marker_in_message_counts_one(self) -> None:
        line = json.dumps({"Message": "event auth.rate_limit.degraded", "State": {}})
        self.assertEqual(1, count_log_events(line + "\n", "auth.rate_limit.degraded"))

    def test_marker_in_message_and_state_counts_one(self) -> None:
        line = json.dumps(
            {
                "Message": "event auth.rate_limit.degraded",
                "State": {"OriginalFormat": "auth.rate_limit.degraded"},
            }
        )
        self.assertEqual(1, count_log_events(line, "auth.rate_limit.degraded"))

    def test_marker_only_in_state_counts_zero(self) -> None:
        line = json.dumps(
            {
                "Message": "unrelated event",
                "State": {"OriginalFormat": "auth.rate_limit.degraded"},
            }
        )
        self.assertEqual(0, count_log_events(line, "auth.rate_limit.degraded"))

    def test_invalid_json_line_containing_marker_fails(self) -> None:
        with self.assertRaises(ValueError) as raised:
            count_log_events("not json auth.rate_limit.degraded", "auth.rate_limit.degraded")
        self.assertIn("auth.rate_limit.degraded", str(raised.exception))

    def test_invalid_json_error_does_not_include_line_content(self) -> None:
        sensitive_value = "fictitious-sensitive-value-9f2c7a41"
        with self.assertRaises(ValueError) as raised:
            count_log_events(
                f"not json {sensitive_value} auth.rate_limit.degraded",
                "auth.rate_limit.degraded",
            )
        message = str(raised.exception)
        self.assertNotIn(sensitive_value, message)
        self.assertIn("auth.rate_limit.degraded", message)
        self.assertIn("line 1", message)
        self.assertIn("JSONDecodeError", message)


if __name__ == "__main__":
    unittest.main()
