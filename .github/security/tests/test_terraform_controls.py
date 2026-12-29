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


if __name__ == "__main__":
    unittest.main()
