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
            self.assertNotIn(forbidden, text)


if __name__ == "__main__":
    unittest.main()
