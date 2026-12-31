#!/usr/bin/env python3
"""Tests for the AssumeRole chain reconstruction script used by playbook Paso 3.2."""

from __future__ import annotations

import copy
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
    def clean_events(self, source: Path) -> list[dict]:
        payload = json.loads(source.read_text(encoding="utf-8"))
        return [
            event for event in payload["Events"] if event.get("EventId") != "evt-malformed"
        ]

    def run_clean(
        self,
        run_dir: Path,
        *,
        us_events: list[dict] | None = None,
        eu_events: list[dict] | None = None,
    ) -> dict:
        run_dir.mkdir(parents=True, exist_ok=True)
        us = self.clean_events(US_EAST) if us_events is None else us_events
        eu = self.clean_events(EU_WEST) if eu_events is None else eu_events
        us_path = run_dir / "us-east-1.json"
        eu_path = run_dir / "eu-west-1.json"
        us_path.write_text(json.dumps({"Events": us}), encoding="utf-8")
        eu_path.write_text(json.dumps({"Events": eu}), encoding="utf-8")
        proc, result = run_script(
            [("us-east-1", us_path), ("eu-west-1", eu_path)],
            expected_regions=["us-east-1", "eu-west-1"],
        )
        self.assertEqual(0, proc.returncode, proc.stderr)
        return result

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

    def test_identical_duplicate_successful_hop_processes_once(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            baseline = self.run_clean(temp_path / "baseline")
            duplicated_eu = self.clean_events(EU_WEST)
            hop = next(event for event in duplicated_eu if event["EventId"] == "evt-hop-1")
            duplicated_eu.append(copy.deepcopy(hop))
            result = self.run_clean(temp_path / "duplicated", eu_events=duplicated_eu)
        self.assertTrue(result["reconstruction_complete"])
        self.assertEqual("complete", result["reconstruction_status"])
        self.assertEqual([], result["limitations"])
        self.assertEqual(
            1, [item["event_id"] for item in result["chain_hops"]].count("evt-hop-1")
        )
        self.assertEqual(baseline["chain_hops"], result["chain_hops"])
        self.assertEqual(baseline["principal_arns"], result["principal_arns"])
        self.assertEqual(baseline["access_key_ids"], result["access_key_ids"])
        self.assertEqual(baseline["role_arns"], result["role_arns"])

    def test_identical_duplicate_failed_attempt_processes_once(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            duplicated_us = self.clean_events(US_EAST)
            failed = next(
                event for event in duplicated_us if event["EventId"] == "evt-chain-failed"
            )
            duplicated_us.append(copy.deepcopy(failed))
            result = self.run_clean(Path(temp_dir), us_events=duplicated_us)
        self.assertTrue(result["reconstruction_complete"])
        self.assertEqual([], result["limitations"])
        self.assertEqual(1, len(result["attempts"]))
        self.assertEqual("evt-chain-failed", result["attempts"][0]["event_id"])

    def test_identical_duplicate_cross_account_escalation_processes_once(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            duplicated_us = self.clean_events(US_EAST)
            cross_account = next(
                event for event in duplicated_us if event["EventId"] == "evt-cross-account"
            )
            duplicated_us.append(copy.deepcopy(cross_account))
            result = self.run_clean(Path(temp_dir), us_events=duplicated_us)
        self.assertTrue(result["reconstruction_complete"])
        self.assertEqual([], result["limitations"])
        self.assertEqual(1, len(result["escalations"]))
        escalation = result["escalations"][0]
        self.assertEqual(
            "arn:aws:iam::999988887777:role/OtherAccountAdmin", escalation["role_arn"]
        )
        self.assertEqual(["evt-cross-account"], escalation["source_event_ids"])
        self.assertEqual(
            len(escalation["source_event_ids"]), len(set(escalation["source_event_ids"]))
        )
        self.assertEqual(
            1,
            [item["event_id"] for item in result["chain_hops"]].count("evt-cross-account"),
        )

    def test_wrapper_event_id_mismatch_is_limited_and_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            eu_events = self.clean_events(EU_WEST)
            hop = next(event for event in eu_events if event["EventId"] == "evt-hop-1")
            hop["EventId"] = "evt-wrapper-mismatch"
            result = self.run_clean(Path(temp_dir), eu_events=eu_events)
        self.assertFalse(result["reconstruction_complete"])
        mismatch = next(
            item for item in result["limitations"] if item["event_id"] == "evt-hop-1"
        )
        self.assertIn("evt-wrapper-mismatch", mismatch["reason"])
        self.assertIn("evt-hop-1", mismatch["reason"])
        hop_ids = {item["event_id"] for item in result["chain_hops"]}
        self.assertNotIn("evt-hop-1", hop_ids)
        self.assertNotIn("evt-wrapper-mismatch", hop_ids)
        self.assertNotIn("ASIA1111111111111111", result["access_key_ids"])
        self.assertNotIn("arn:aws:iam::111122223333:role/ChainRoleA", result["role_arns"])

    def test_same_event_id_with_different_content_is_identity_anomaly(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            eu_events = self.clean_events(EU_WEST)
            original = next(event for event in eu_events if event["EventId"] == "evt-hop-1")
            conflicting = copy.deepcopy(original)
            decoded = json.loads(conflicting["CloudTrailEvent"])
            decoded["requestParameters"]["roleArn"] = (
                "arn:aws:iam::111122223333:role/ConflictTargetRole"
            )
            decoded["responseElements"]["credentials"]["accessKeyId"] = (
                "ASIACONFLICT00000000"
            )
            decoded["responseElements"]["assumedRoleUser"]["arn"] = (
                "arn:aws:sts::111122223333:assumed-role/ConflictTargetRole/conflict-session"
            )
            conflicting["CloudTrailEvent"] = json.dumps(decoded)
            eu_events.append(conflicting)
            result = self.run_clean(Path(temp_dir), eu_events=eu_events)
        self.assertFalse(result["reconstruction_complete"])
        anomaly = next(
            item for item in result["limitations"] if item["event_id"] == "evt-hop-1"
        )
        self.assertIn("identity anomaly", anomaly["reason"])
        self.assertIn("different content", anomaly["reason"])
        hop_ids = {item["event_id"] for item in result["chain_hops"]}
        self.assertNotIn("evt-hop-1", hop_ids)
        self.assertNotIn("ASIA1111111111111111", result["access_key_ids"])
        self.assertNotIn("ASIACONFLICT00000000", result["access_key_ids"])
        self.assertNotIn("arn:aws:iam::111122223333:role/ChainRoleA", result["role_arns"])
        self.assertNotIn(
            "arn:aws:iam::111122223333:role/ConflictTargetRole", result["role_arns"]
        )

    def test_missing_internal_event_id_is_limited_and_excluded(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            us_events = self.clean_events(US_EAST)
            missing = next(event for event in us_events if event["EventId"] == "evt-hop-3")
            missing["EventId"] = "evt-missing-internal"
            decoded = json.loads(missing["CloudTrailEvent"])
            del decoded["eventID"]
            missing["CloudTrailEvent"] = json.dumps(decoded)
            result = self.run_clean(Path(temp_dir), us_events=us_events)
        self.assertFalse(result["reconstruction_complete"])
        limitation = next(
            item for item in result["limitations"] if item["event_id"] == "evt-missing-internal"
        )
        self.assertIn("missing internal eventID", limitation["reason"])
        hop_ids = {item["event_id"] for item in result["chain_hops"]}
        self.assertNotIn("evt-hop-3", hop_ids)
        self.assertNotIn("evt-missing-internal", hop_ids)
        self.assertNotIn("ASIA3333333333333333", result["access_key_ids"])
        self.assertNotIn("arn:aws:iam::111122223333:role/ChainRoleC", result["role_arns"])

    def test_duplicate_and_conflict_handling_is_order_independent(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            us_events = self.clean_events(US_EAST)
            eu_events = self.clean_events(EU_WEST)
            hop3 = next(event for event in us_events if event["EventId"] == "evt-hop-3")
            hop1 = next(event for event in eu_events if event["EventId"] == "evt-hop-1")
            conflict = copy.deepcopy(hop1)
            decoded = json.loads(conflict["CloudTrailEvent"])
            decoded["requestParameters"]["roleArn"] = (
                "arn:aws:iam::111122223333:role/AlternateTargetRole"
            )
            conflict["CloudTrailEvent"] = json.dumps(decoded)
            us_events.append(copy.deepcopy(hop3))
            eu_events.append(conflict)

            forward = self.run_clean(
                temp_path / "forward", us_events=us_events, eu_events=eu_events
            )
            backward = self.run_clean(
                temp_path / "backward",
                us_events=list(reversed(us_events)),
                eu_events=list(reversed(eu_events)),
            )
        self.assertEqual(forward, backward)
        self.assertFalse(forward["reconstruction_complete"])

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
