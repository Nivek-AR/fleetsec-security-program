#!/usr/bin/env python3
"""Tests for the AssumeRole chain reconstruction script used by playbook Paso 3.2."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPT = REPO_ROOT / "docs" / "incident-response" / "reconstruct_role_chain.py"
FIXTURES = REPO_ROOT / ".github" / "security" / "fixtures" / "role-chain"
SEED_ARN = "arn:aws:iam::111122223333:user/ops/svc-monitoring"
US_EAST = FIXTURES / "us-east-1.json"
EU_WEST = FIXTURES / "eu-west-1.json"


def run_script(
    event_files: list[tuple[str, Path]],
    failed_regions: list[str] | None = None,
    expected_regions: list[str] | None = None,
) -> tuple[subprocess.CompletedProcess, dict]:
    command = [sys.executable, str(SCRIPT), "--seed-arn", SEED_ARN]
    for region, path in event_files:
        command.extend(["--events", f"{region}={path}"])
    for region in failed_regions or []:
        command.extend(["--failed-region", region])
    for region in expected_regions or []:
        command.extend(["--expected-region", region])
    proc = subprocess.run(
        command,
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=60,
    )
    return proc, json.loads(proc.stdout) if proc.stdout.strip() else {}


class RoleChainReconstructionTests(unittest.TestCase):
    def fixture_run(self) -> tuple[subprocess.CompletedProcess, dict]:
        failed_regions = [
            line.strip()
            for line in (FIXTURES / "failed-regions.txt").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        return run_script(
            [("us-east-1", US_EAST), ("eu-west-1", EU_WEST)],
            failed_regions=failed_regions,
            expected_regions=["us-east-1", "eu-west-1", "ap-south-1"],
        )

    def test_api_chain_console_switch_and_inventory(self) -> None:
        proc, result = self.fixture_run()
        self.assertEqual(0, proc.returncode, proc.stderr)

        chain_a = "arn:aws:sts::111122223333:assumed-role/ChainRoleA/session-a"
        chain_b = "arn:aws:sts::111122223333:assumed-role/ChainRoleB/session-b"
        chain_c = "arn:aws:iam::999988887777:role/OtherAccountAdmin"
        self.assertIn(SEED_ARN, result["principal_arns"])
        self.assertIn(chain_a, result["principal_arns"])
        self.assertIn("arn:aws:sts::111122223333:assumed-role/ChainRoleB/session-b", result["principal_arns"])
        self.assertIn("arn:aws:sts::111122223333:assumed-role/ChainRoleC/session-c", result["principal_arns"])
        self.assertIn(
            "arn:aws:sts::111122223333:assumed-role/ConsoleSwitchRole/console-session",
            result["principal_arns"],
        )
        self.assertEqual(
            [
                "ASIA1111111111111111",
                "ASIA2222222222222222",
                "ASIA3333333333333333",
                "ASIA4444444444444444",
                "ASIA5555555555555555",
            ],
            result["access_key_ids"],
        )
        self.assertEqual(
            [
                "arn:aws:iam::111122223333:role/ChainRoleA",
                "arn:aws:iam::111122223333:role/ChainRoleB",
                "arn:aws:iam::111122223333:role/ChainRoleC",
                "arn:aws:iam::111122223333:role/ConsoleSwitchRole",
                "arn:aws:iam::999988887777:role/OtherAccountAdmin",
            ],
            result["role_arns"],
        )
        self.assertEqual(
            ["ChainRoleA", "ChainRoleB", "ChainRoleC", "ConsoleSwitchRole"],
            result["local_role_names"],
        )
        self.assertIn(chain_c, result["cross_account_role_arns"])
        escalation = next(item for item in result["escalations"] if item["role_arn"] == chain_c)
        self.assertTrue(escalation["local_policy_not_applied"])
        self.assertEqual("escalate_to_other_account_incident_response", escalation["action"])

        console_hop = next(
            hop for hop in result["chain_hops"] if hop["event_id"] == "evt-console-switch"
        )
        self.assertEqual(SEED_ARN, console_hop["user_identity_arn"])
        self.assertEqual(
            "arn:aws:iam::111122223333:role/ConsoleSwitchRole", console_hop["role_arn"]
        )

    def test_unrelated_and_legitimate_identities_do_not_enter_chain(self) -> None:
        _, result = self.fixture_run()
        raw = json.dumps(result, ensure_ascii=False)
        for excluded in (
            "svc-monitoring-old",
            "SimilarTargetRole",
            "legit-analyst",
            "LegitSecondRole",
            "ASIAOLDSIMILAR000000",
            "ASIALEGITROLEA000000",
            "ASIALEGITSECOND00000",
            "ASIALEGITROLEB000000",
        ):
            self.assertNotIn(excluded, raw)
        self.assertNotIn("arn:aws:sts::111122223333:assumed-role/ChainRoleA/legit-session", result["principal_arns"])
        self.assertNotIn(
            "arn:aws:sts::111122223333:assumed-role/ChainRoleB/direct-legit",
            result["principal_arns"],
        )

    def test_failed_chain_attempt_is_recorded_without_role_or_credentials(self) -> None:
        _, result = self.fixture_run()
        self.assertEqual(1, len(result["attempts"]))
        attempt = result["attempts"][0]
        self.assertEqual("evt-chain-failed", attempt["event_id"])
        self.assertEqual("AccessDenied", attempt["error_code"])
        self.assertEqual(
            "arn:aws:iam::111122223333:role/FailedTargetRole", attempt["role_arn"]
        )
        self.assertNotIn("arn:aws:iam::111122223333:role/FailedTargetRole", result["role_arns"])

    def test_malformed_event_and_failed_region_mark_incomplete_reconstruction(self) -> None:
        _, result = self.fixture_run()
        self.assertFalse(result["reconstruction_complete"])
        self.assertEqual("incomplete", result["reconstruction_status"])
        self.assertEqual("reconstrucción incompleta", result["reconstruction_message"])
        self.assertEqual(["ap-south-1"], result["regions_failed"])
        self.assertEqual(["ap-south-1", "eu-west-1", "us-east-1"], result["regions_queried"])
        self.assertTrue(any(item["event_id"] == "evt-malformed" for item in result["limitations"]))
        malformed = next(item for item in result["limitations"] if item["event_id"] == "evt-malformed")
        self.assertEqual("us-east-1", malformed["region"])
        self.assertIn("not valid JSON", malformed["reason"])

    def test_session_token_never_appears_in_output(self) -> None:
        proc, result = self.fixture_run()
        self.assertNotIn("FIXTURE_SESSION_TOKEN", proc.stdout)
        self.assertNotIn("sessionToken", proc.stdout)
        self.assertNotIn("sessionToken", json.dumps(result))

    def test_algorithm_is_order_independent(self) -> None:
        _, baseline = self.fixture_run()
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            reordered = {}
            for region, source in (("us-east-1", US_EAST), ("eu-west-1", EU_WEST)):
                payload = json.loads(source.read_text(encoding="utf-8"))
                payload["Events"] = list(reversed(payload["Events"]))
                target = temp_path / f"{region}.json"
                target.write_text(json.dumps(payload), encoding="utf-8")
                reordered[region] = target
            _, shuffled = run_script(
                [("us-east-1", reordered["us-east-1"]), ("eu-west-1", reordered["eu-west-1"])],
                failed_regions=["ap-south-1"],
                expected_regions=["us-east-1", "eu-west-1", "ap-south-1"],
            )
        self.assertEqual(baseline, shuffled)

    def test_complete_reconstruction_without_region_gaps_or_limitations(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            payload = json.loads(US_EAST.read_text(encoding="utf-8"))
            payload["Events"] = [
                event for event in payload["Events"] if event.get("EventId") != "evt-malformed"
            ]
            clean_us_east = temp_path / "us-east-1.json"
            clean_us_east.write_text(json.dumps(payload), encoding="utf-8")
            _, result = run_script(
                [("us-east-1", clean_us_east), ("eu-west-1", EU_WEST)],
                expected_regions=["us-east-1", "eu-west-1"],
            )
        self.assertTrue(result["reconstruction_complete"])
        self.assertEqual("complete", result["reconstruction_status"])
        self.assertEqual("reconstrucción completa", result["reconstruction_message"])
        self.assertEqual([], result["limitations"])
        self.assertEqual([], result["regions_failed"])

    def test_missing_expected_region_marks_incomplete(self) -> None:
        _, result = run_script(
            [("us-east-1", US_EAST), ("eu-west-1", EU_WEST)],
            expected_regions=["us-east-1", "eu-west-1", "eu-central-1"],
        )
        self.assertIn("eu-central-1", result["regions_missing"])
        self.assertFalse(result["reconstruction_complete"])
        self.assertEqual("reconstrucción incompleta", result["reconstruction_message"])

    def test_events_missing_required_fields_are_recorded_as_limitations(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            events = [
                {"EventId": "missing-ct", "EventName": "AssumeRole"},
                {
                    "EventId": "missing-identity",
                    "EventName": "AssumeRole",
                    "CloudTrailEvent": json.dumps(
                        {
                            "eventSource": "sts.amazonaws.com",
                            "eventName": "AssumeRole",
                            "requestParameters": {
                                "roleArn": "arn:aws:iam::111122223333:role/NoIdentity"
                            },
                        }
                    ),
                },
            ]
            path = temp_path / "events.json"
            path.write_text(json.dumps({"Events": events}), encoding="utf-8")
            _, result = run_script([("us-east-1", path)], expected_regions=["us-east-1"])
        reasons = {item["event_id"]: item["reason"] for item in result["limitations"]}
        self.assertIn("missing-ct", reasons)
        self.assertIn("missing-identity", reasons)
        self.assertFalse(result["reconstruction_complete"])


if __name__ == "__main__":
    unittest.main()
