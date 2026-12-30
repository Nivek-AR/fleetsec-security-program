#!/usr/bin/env python3
"""Static contract checks for the PR 5 Sigma rules (detections/sigma/*.yml)."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
SIGMA_DIR = REPO_ROOT / "detections" / "sigma"
REQUIRED_DETECTION_FIELDS = (
    "title",
    "id",
    "status",
    "description",
    "references",
    "author",
    "date",
    "logsource",
    "detection",
    "falsepositives",
    "level",
    "tags",
)
INDICATOR_KEYWORDS = (
    "indicator=UNION_SELECT",
    "indicator=QUOTE_BOOLEAN",
    "indicator=SQL_COMMENT",
    "indicator=STACKED_QUERY",
    "indicator=SLEEP_CALL",
    "indicator=INFORMATION_SCHEMA",
)


def load_rules() -> tuple[list[dict], list[dict]]:
    detections: list[dict] = []
    correlations: list[dict] = []
    for path in sorted(SIGMA_DIR.glob("*.yml")):
        documents = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
        documents = [doc for doc in documents if isinstance(doc, dict)]
        for doc in documents:
            if "correlation" in doc:
                correlations.append(doc)
            else:
                detections.append(doc)
    return detections, correlations


def detection_for(detections: list[dict], event_name: str) -> dict:
    for rule in detections:
        selection = rule.get("detection", {}).get("selection", {})
        if isinstance(selection, dict) and selection.get("eventName") == event_name:
            return rule
    raise AssertionError(f"rule with eventName {event_name} not found")


class SigmaRulesContractTests(unittest.TestCase):
    def test_four_detection_rules_and_one_correlation_rule_exist(self) -> None:
        detections, correlations = load_rules()
        self.assertEqual(4, len(detections))
        self.assertEqual(1, len(correlations))
        self.assertEqual(5, len(list(SIGMA_DIR.glob("*.yml"))))
        ids = [rule["id"] for rule in detections + correlations]
        self.assertEqual(len(ids), len(set(ids)), "rule ids must be unique")

    def test_every_detection_rule_has_all_required_fields(self) -> None:
        detections, _ = load_rules()
        for rule in detections:
            for field in REQUIRED_DETECTION_FIELDS:
                self.assertIn(field, rule, f"{field} missing from {rule.get('title')}")
            self.assertTrue(str(rule["id"]).strip())
            self.assertTrue(str(rule["title"]).strip())
            self.assertTrue(str(rule["description"]).strip())
            self.assertTrue(str(rule["author"]).strip())
            self.assertTrue(str(rule["date"]).strip())
            self.assertIsInstance(rule["references"], list)
            self.assertTrue(rule["references"])
            self.assertIsInstance(rule["falsepositives"], list)
            self.assertTrue(rule["falsepositives"])
            self.assertIsInstance(rule["tags"], list)
            self.assertTrue(rule["tags"])
            for tag in rule["tags"]:
                self.assertTrue(str(tag).startswith("attack."), f"invalid ATT&CK tag {tag}")
            logsource = rule["logsource"]
            self.assertIsInstance(logsource, dict)
            self.assertTrue(logsource.get("product"))
            detection = rule["detection"]
            self.assertIsInstance(detection, dict)
            self.assertIn("condition", detection)
            search_items = [key for key in detection if key != "condition"]
            self.assertTrue(search_items, f"no search identifiers in {rule.get('title')}")

    def test_rule1_attach_admin_policy_uses_cloudtrail_event_time_hour_window_regex(self) -> None:
        detections, _ = load_rules()
        rule = detection_for(detections, "AttachUserPolicy")
        self.assertEqual({"product": "aws", "service": "cloudtrail"}, rule["logsource"])
        selection = rule["detection"]["selection"]
        self.assertEqual("iam.amazonaws.com", selection["eventSource"])
        self.assertEqual("arn:aws:iam::aws:policy/AdministratorAccess", selection["requestParameters.policyArn"])
        self.assertEqual("selection", rule["detection"]["condition"])
        pattern = selection["eventTime|re"]
        self.assertIsInstance(pattern, str)
        compiled = re.compile(pattern)
        for inside in ("2026-12-30T00:00:00Z", "2026-12-30T05:59:59Z", "2026-12-30T03:15:00.123Z"):
            self.assertIsNotNone(compiled.fullmatch(inside), inside)
        for outside in ("2026-12-30T06:00:00Z", "2026-12-30T23:59:59Z", "2026-12-30T12:00:00Z"):
            self.assertIsNone(compiled.fullmatch(outside), outside)

    def test_rule2_delete_trail_attempt_includes_denied_and_is_critical(self) -> None:
        detections, _ = load_rules()
        rule = detection_for(detections, "DeleteTrail")
        self.assertEqual({"product": "aws", "service": "cloudtrail"}, rule["logsource"])
        self.assertEqual("cloudtrail.amazonaws.com", rule["detection"]["selection"]["eventSource"])
        self.assertEqual("critical", rule["level"])
        self.assertNotIn("errorCode", rule["detection"]["selection"])
        self.assertEqual("selection", rule["detection"]["condition"])

    def test_rule3_application_sqli_telemetry_uses_real_log_fields_and_indicator_keywords(self) -> None:
        detections, _ = load_rules()
        app_rule = None
        for candidate in detections:
            if candidate.get("logsource", {}).get("product") == "fleetsec":
                app_rule = candidate
                break
        self.assertIsNotNone(app_rule, "application log rule not found")
        self.assertEqual("api", app_rule["logsource"].get("service"))
        self.assertEqual("high", app_rule["level"])
        selection = app_rule["detection"]["selection"]
        self.assertEqual("FleetSec.Security.SqlInjection", selection["Category"])
        self.assertEqual(9001, selection["EventId"])
        self.assertEqual(INDICATOR_KEYWORDS, tuple(app_rule["detection"]["keywords"]))
        self.assertEqual("selection and keywords", app_rule["detection"]["condition"])

    def test_rule4_base_s3_getobject_and_correlation_contract(self) -> None:
        detections, correlations = load_rules()
        base = detection_for(detections, "GetObject")
        self.assertEqual({"product": "aws", "service": "cloudtrail"}, base["logsource"])
        self.assertEqual("s3.amazonaws.com", base["detection"]["selection"]["eventSource"])
        self.assertEqual("selection", base["detection"]["condition"])

        self.assertEqual(1, len(correlations))
        correlation_rule = correlations[0]
        for field in ("title", "id", "status", "description", "references", "author", "date", "level", "tags", "falsepositives"):
            self.assertIn(field, correlation_rule, f"{field} missing from correlation rule")
        self.assertNotEqual(base["id"], correlation_rule["id"])
        correlation = correlation_rule["correlation"]
        self.assertEqual("event_count", correlation["type"])
        self.assertEqual("5m", correlation["timespan"])
        self.assertEqual({"gt": 100}, correlation["condition"])
        self.assertIn("userIdentity.arn", correlation["group-by"])
        self.assertIn("requestParameters.bucketName", correlation["group-by"])
        self.assertEqual([base["id"]], correlation["rules"])
        referenced_id = correlation["rules"][0]
        self.assertIn(referenced_id, {rule["id"] for rule in detections})
        self.assertEqual(base["id"], referenced_id)


if __name__ == "__main__":
    unittest.main()
