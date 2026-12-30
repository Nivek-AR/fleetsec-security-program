#!/usr/bin/env python3
"""Static controls over the Terraform module sources that terraform test cannot express."""

from __future__ import annotations

import unittest
from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parents[3] / "modules" / "security-baseline"


def module_sources() -> str:
    return "\n".join(
        path.read_text(encoding="utf-8")
        for path in sorted(MODULE_DIR.glob("*.tf"))
    )


class TerraformStaticControlsTests(unittest.TestCase):
    def test_no_secret_version_exists_in_terraform(self) -> None:
        self.assertNotIn("aws_secretsmanager_secret_version", module_sources())

    def test_no_local_lab_service_urls_or_broker_in_task_definition(self) -> None:
        ecs = MODULE_DIR / "ecs.tf"
        if not ecs.is_file():
            self.skipTest("ecs.tf not present yet")
        text = ecs.read_text(encoding="utf-8")
        code = "\n".join(line.split("#", 1)[0] for line in text.splitlines())
        for forbidden in (
            "DYNAMODB_SERVICE_URL",
            "SECRETS_BROKER_CA_URL",
            "_URL\"",
            "fleetpay-sim",
            "diag-sim",
            "dynamodb-local",
            "127.0.0.1",
            "host.docker.internal",
        ):
            self.assertNotIn(forbidden, code)


    def test_container_image_tag_is_never_latest(self) -> None:
        variables = (MODULE_DIR / "variables.tf").read_text(encoding="utf-8")
        self.assertIn('var.image_tag != "latest"', variables)

    def test_alb_has_only_one_https_listener_and_no_access_logs(self) -> None:
        alb = (MODULE_DIR / "alb.tf").read_text(encoding="utf-8")
        self.assertEqual(alb.count('resource "aws_lb_listener"'), 1)
        self.assertIn('resource "aws_lb_listener" "https"', alb)
        self.assertIn('protocol          = "HTTPS"', alb)
        self.assertNotIn("access_logs", alb)

    def test_acm_certificates_use_create_before_destroy_and_dns_validation(self) -> None:
        certificates = (MODULE_DIR / "certificates.tf").read_text(encoding="utf-8")
        self.assertEqual(certificates.count('resource "aws_acm_certificate"'), 2)
        self.assertEqual(certificates.count('validation_method = "DNS"'), 2)
        self.assertEqual(certificates.count("create_before_destroy = true"), 4)
        self.assertNotIn("*.", certificates)
        self.assertNotIn('data "', certificates)

    def test_dockerfile_declares_volume_for_mounted_paths(self) -> None:
        dockerfile = (MODULE_DIR.parents[1] / "docker" / "Dockerfile.secure").read_text(encoding="utf-8")
        self.assertIn("VOLUME [\"/app/data\", \"/tmp\"]", dockerfile)

    def test_exactly_four_metric_filters_and_four_alarms(self) -> None:
        monitoring = (MODULE_DIR / "monitoring.tf").read_text(encoding="utf-8")
        self.assertEqual(monitoring.count('resource "aws_cloudwatch_log_metric_filter"'), 4)
        self.assertEqual(monitoring.count('resource "aws_cloudwatch_metric_alarm"'), 4)

    def test_cloudtrail_has_no_event_selectors_or_management_exclusions(self) -> None:
        cloudtrail = (MODULE_DIR / "cloudtrail.tf").read_text(encoding="utf-8")
        code = "\n".join(line.split("#", 1)[0] for line in cloudtrail.splitlines())
        self.assertIn("include_global_service_events = true", code)
        self.assertNotIn("event_selector", code)
        self.assertNotIn("advanced_event_selector", code)
        self.assertNotIn("exclude_management_event_sources", code)

    def test_cloudtrail_retires_ckv2_aws_10_and_keeps_ckv_aws_252(self) -> None:
        cloudtrail = (MODULE_DIR / "cloudtrail.tf").read_text(encoding="utf-8")
        self.assertNotIn("CKV2_AWS_10", cloudtrail)
        self.assertIn("#checkov:skip=CKV_AWS_252:", cloudtrail)
        skip_line = next(line for line in cloudtrail.splitlines() if "#checkov:skip=CKV_AWS_252:" in line)
        for required in ("Accepted risk", "Kevin Avilez", "2026-12-29", "B4-03"):
            self.assertIn(required, skip_line)

    def test_no_event_bus_policy_and_no_deprecated_guardduty_datasources(self) -> None:
        sources = module_sources()
        self.assertNotIn("aws_cloudwatch_event_bus_policy", sources)
        guardduty = (MODULE_DIR / "guardduty.tf").read_text(encoding="utf-8")
        code = "\n".join(line.split("#", 1)[0] for line in guardduty.splitlines())
        self.assertNotIn("datasources", code)
        self.assertIn("S3_DATA_EVENTS", code)
        self.assertIn("EBS_MALWARE_PROTECTION", code)
        self.assertIn('finding_publishing_frequency = "FIFTEEN_MINUTES"', code)


if __name__ == "__main__":
    unittest.main()
