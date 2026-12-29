#!/usr/bin/env python3
"""Negative tests for the trusted gate policy preparation (B4-02)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

SECURITY_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SECURITY_DIR))

import common  # noqa: E402
import gate_policy  # noqa: E402


def gate_policy_doc(**overrides):
    policy = {
        "version": "terraform-gate-1",
        "fixtures_manifest": "fixtures/terraform-gate/manifest.json",
        "wildcard_exceptions": [
            {
                "id": "base-exception",
                "resource_type": "aws_kms_key",
                "policy_kind": "key_policy",
                "sid": "KeyAdministration",
                "effect": "Allow",
                "actions": ["kms:*"],
                "resources": ["*"],
                "conditions": None,
                "expected_uses": 2,
            }
        ],
        "tolerated_unknowns": [
            {
                "address": "module.m.aws_cloudtrail.main",
                "fields": ["kms_key_id"],
                "allow_reference": "aws_kms_key.s3.arn",
                "reason": "base",
            }
        ],
    }
    policy.update(overrides)
    return policy


class GatePolicyMergeTests(unittest.TestCase):
    def test_strict_additions_are_merged(self) -> None:
        candidate = gate_policy_doc(
            wildcard_exceptions=gate_policy_doc()["wildcard_exceptions"]
            + [
                {
                    "id": "new-exception",
                    "resource_type": "aws_iam_role_policy",
                    "policy_kind": "iam_policy",
                    "sid": "AllowEcrAuthorizationToken",
                    "effect": "Allow",
                    "actions": ["ecr:GetAuthorizationToken"],
                    "resources": ["*"],
                    "conditions": None,
                    "expected_uses": 1,
                    "reason": "documented official exception",
                    "source": {
                        "url": "https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_execution_IAM_role.html",
                        "section": "Amazon ECR permissions",
                    },
                }
            ],
            tolerated_unknowns=gate_policy_doc()["tolerated_unknowns"]
            + [
                {
                    "address": "module.m.aws_db_instance.main",
                    "fields": ["kms_key_id"],
                    "allow_reference": "aws_kms_key.rds.arn",
                    "reason": "new tolerance",
                }
            ],
        )
        merged = gate_policy.merge_gate_policy(gate_policy_doc(), candidate)
        self.assertEqual([e["id"] for e in merged["wildcard_exceptions"]], ["base-exception", "new-exception"])
        self.assertEqual(len(merged["tolerated_unknowns"]), 2)

    def test_modified_or_removed_base_exception_is_rejected(self) -> None:
        candidate = gate_policy_doc()
        candidate["wildcard_exceptions"] = []
        with self.assertRaises(common.PipelineError):
            gate_policy.merge_gate_policy(gate_policy_doc(), candidate)
        candidate = gate_policy_doc()
        candidate["wildcard_exceptions"] = [dict(gate_policy_doc()["wildcard_exceptions"][0], expected_uses=99)]
        with self.assertRaises(common.PipelineError):
            gate_policy.merge_gate_policy(gate_policy_doc(), candidate)

    def test_modified_or_removed_base_tolerance_is_rejected(self) -> None:
        candidate = gate_policy_doc()
        candidate["tolerated_unknowns"] = []
        with self.assertRaises(common.PipelineError):
            gate_policy.merge_gate_policy(gate_policy_doc(), candidate)
        candidate = gate_policy_doc()
        candidate["tolerated_unknowns"] = [
            dict(gate_policy_doc()["tolerated_unknowns"][0], allow_reference="aws_kms_key.logs.arn")
        ]
        with self.assertRaises(common.PipelineError):
            gate_policy.merge_gate_policy(gate_policy_doc(), candidate)

    def test_tolerance_for_existing_address_and_fields_is_rejected(self) -> None:
        candidate = gate_policy_doc()
        candidate["tolerated_unknowns"] = gate_policy_doc()["tolerated_unknowns"] + [
            {
                "address": "module.m.aws_cloudtrail.main",
                "fields": ["kms_key_id"],
                "allow_reference": "aws_kms_key.other.arn",
                "reason": "bypass",
            }
        ]
        with self.assertRaises(common.PipelineError):
            gate_policy.merge_gate_policy(gate_policy_doc(), candidate)

    def test_duplicate_candidate_exception_identity_is_rejected(self) -> None:
        candidate = gate_policy_doc()
        new = {
            "id": "new-exception",
            "resource_type": "aws_kms_key",
            "policy_kind": "key_policy",
            "sid": "KeyAdministration",
            "effect": "Allow",
            "actions": ["kms:*"],
            "resources": ["*"],
            "conditions": None,
            "expected_uses": 1,
        }
        candidate["wildcard_exceptions"] = gate_policy_doc()["wildcard_exceptions"] + [new, dict(new, id="other")]
        with self.assertRaises(common.PipelineError):
            gate_policy.merge_gate_policy(gate_policy_doc(), candidate)


    def test_added_exception_requires_reason_and_official_source(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            base, candidate = GateBaseRuleRegressionTests().build_tree(
                tmp,
                "def evaluate_plan(plan, cfg):\n    return {'findings': []}\n",
            )
            (candidate / "fixtures").mkdir(parents=True, exist_ok=True)
            (candidate / "fixtures" / "manifest.json").write_text(
                (base / "fixtures" / "manifest.json").read_text(encoding="utf-8"), encoding="utf-8"
            )
            base_policy = json.loads((base / "policy.json").read_text(encoding="utf-8"))
            candidate_policy = json.loads((base / "policy.json").read_text(encoding="utf-8"))
            exception = {
                "id": "added-exception",
                "resource_type": "aws_iam_role_policy",
                "policy_kind": "iam_policy",
                "sid": "AllowEcrAuthorizationToken",
                "effect": "Allow",
                "actions": ["ecr:GetAuthorizationToken"],
                "resources": ["*"],
                "conditions": None,
                "expected_uses": 1,
                "reason": "added rationale",
                "source": {
                    "url": "https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_execution_IAM_role.html",
                    "section": "Amazon ECR permissions",
                },
            }
            candidate_policy["terraform_gate"]["wildcard_exceptions"] = [exception]
            (candidate / "policy.json").write_text(json.dumps(candidate_policy), encoding="utf-8")
            without_reason = dict(exception)
            without_reason.pop("reason")
            candidate_policy["terraform_gate"]["wildcard_exceptions"] = [without_reason]
            (candidate / "policy.json").write_text(json.dumps(candidate_policy), encoding="utf-8")
            with self.assertRaises(common.PipelineError):
                gate_policy.merge_gate_policy(base_policy["terraform_gate"], candidate_policy["terraform_gate"])
            without_source = dict(exception)
            without_source.pop("source")
            candidate_policy["terraform_gate"]["wildcard_exceptions"] = [without_source]
            (candidate / "policy.json").write_text(json.dumps(candidate_policy), encoding="utf-8")
            with self.assertRaises(common.PipelineError):
                gate_policy.merge_gate_policy(base_policy["terraform_gate"], candidate_policy["terraform_gate"])
            bad_source = dict(
                exception,
                source={"url": "https://example.com/not-official", "section": "x"},
            )
            candidate_policy["terraform_gate"]["wildcard_exceptions"] = [bad_source]
            with self.assertRaises(common.PipelineError):
                gate_policy.merge_gate_policy(base_policy["terraform_gate"], candidate_policy["terraform_gate"])
            candidate_policy["terraform_gate"]["wildcard_exceptions"] = [exception]
            (candidate / "policy.json").write_text(json.dumps(candidate_policy), encoding="utf-8")
            merged = gate_policy.merge_gate_policy(base_policy["terraform_gate"], candidate_policy["terraform_gate"])
            self.assertEqual(merged["wildcard_exceptions"], [exception])


class GateManifestMergeTests(unittest.TestCase):
    def base_manifest(self):
        return {
            "variants": [
                {"name": "positive", "expect": "pass", "expected_rules": []},
                {"name": "sg-open", "expect": "fail", "expected_rules": ["SG_OPEN_WORLD"]},
            ],
            "hcl_root": {"expect": "fail", "expected_rules": ["SG_OPEN_WORLD"]},
        }

    def test_superset_rules_and_new_variants_are_accepted(self) -> None:
        candidate = {
            "variants": [
                {"name": "positive", "expect": "pass", "expected_rules": []},
                {"name": "sg-open", "expect": "fail", "expected_rules": ["SG_OPEN_WORLD", "SG_RULE_CIDR_NOT_ALLOWED"]},
                {"name": "nat", "expect": "fail", "expected_rules": ["NAT_NOT_ALLOWED"]},
            ],
            "hcl_root": {"expect": "fail", "expected_rules": ["SG_OPEN_WORLD", "SG_RULE_CIDR_NOT_ALLOWED"]},
        }
        merged = gate_policy.merge_manifest(self.base_manifest(), candidate)
        self.assertIn("nat", [v["name"] for v in merged["variants"]])

    def test_deleted_variant_or_weakened_expected_rules_are_rejected(self) -> None:
        candidate = {
            "variants": [{"name": "positive", "expect": "pass", "expected_rules": []}],
            "hcl_root": {"expect": "fail", "expected_rules": ["SG_OPEN_WORLD"]},
        }
        with self.assertRaises(common.PipelineError):
            gate_policy.merge_manifest(self.base_manifest(), candidate)
        candidate = {
            "variants": [
                {"name": "positive", "expect": "pass", "expected_rules": []},
                {"name": "sg-open", "expect": "fail", "expected_rules": []},
            ],
            "hcl_root": {"expect": "fail", "expected_rules": ["SG_OPEN_WORLD"]},
        }
        with self.assertRaises(common.PipelineError):
            gate_policy.merge_manifest(self.base_manifest(), candidate)
        candidate = {
            "variants": [
                {"name": "positive", "expect": "pass", "expected_rules": []},
                {"name": "sg-open", "expect": "pass", "expected_rules": []},
            ],
            "hcl_root": {"expect": "fail", "expected_rules": ["SG_OPEN_WORLD"]},
        }
        with self.assertRaises(common.PipelineError):
            gate_policy.merge_manifest(self.base_manifest(), candidate)
        candidate = {
            "variants": self.base_manifest()["variants"],
            "hcl_root": {"expect": "fail", "expected_rules": []},
        }
        with self.assertRaises(common.PipelineError):
            gate_policy.merge_manifest(self.base_manifest(), candidate)


class GateBaseRuleRegressionTests(unittest.TestCase):
    def build_tree(self, tmp: Path, candidate_gate_source: str):
        base_dir = tmp / "base"
        (base_dir / "fixtures").mkdir(parents=True)
        cand_dir = tmp / "candidate"
        cand_dir.mkdir()
        policy = {
            "schema": "fleetsec.security-policy.v1",
            "terraform_gate": {
                "fixtures_manifest": "fixtures/manifest.json",
                "wildcard_exceptions": [],
                "tolerated_unknowns": [],
            }
        }
        (base_dir / "policy.json").write_text(json.dumps(policy), encoding="utf-8")
        (base_dir / "fixtures" / "manifest.json").write_text(
            json.dumps(
                {
                    "variants": [
                        {"name": "positive", "expect": "pass", "expected_rules": []},
                        {"name": "sg-open", "expect": "fail", "expected_rules": ["SG_OPEN_WORLD"]},
                    ]
                }
            ),
            encoding="utf-8",
        )
        (base_dir / "terraform_gate_fixtures.py").write_text(
            "def build_plan(variant):\n"
            "    return {'variant': variant}\n",
            encoding="utf-8",
        )
        (cand_dir / "terraform_gate.py").write_text(candidate_gate_source, encoding="utf-8")
        (cand_dir / "terraform_gate_fixtures.py").write_text("def build_plan(variant):\n    return {}\n", encoding="utf-8")
        return base_dir, cand_dir

    BASE_MANIFEST = {
        "variants": [
            {"name": "positive", "expect": "pass", "expected_rules": []},
            {"name": "sg-open", "expect": "fail", "expected_rules": ["SG_OPEN_WORLD"]},
        ]
    }

    def test_candidate_gate_must_reproduce_base_rule_expectations(self) -> None:
        source = (
            "def evaluate_plan(plan, cfg):\n"
            "    if plan['variant'] == 'sg-open':\n"
            "        return {'findings': [{'rule': 'SG_OPEN_WORLD'}]}\n"
            "    return {'findings': []}\n"
        )
        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            base_dir, cand_dir = self.build_tree(tmp, source)
            gate_policy.check_base_rules(base_dir, cand_dir, self.BASE_MANIFEST)
        weakened = (
            "def evaluate_plan(plan, cfg):\n"
            "    return {'findings': []}\n"
        )
        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            base_dir, cand_dir = self.build_tree(tmp, weakened)
            with self.assertRaises(common.PipelineError):
                gate_policy.check_base_rules(base_dir, cand_dir, self.BASE_MANIFEST)
        noisy = (
            "def evaluate_plan(plan, cfg):\n"
            "    if plan['variant'] == 'sg-open':\n"
            "        return {'findings': [{'rule': 'SG_OPEN_WORLD'}]}\n"
            "    return {'findings': [{'rule': 'NEW_FALSE_POSITIVE'}]}\n"
        )
        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            base_dir, cand_dir = self.build_tree(tmp, noisy)
            with self.assertRaises(common.PipelineError):
                gate_policy.check_base_rules(base_dir, cand_dir, self.BASE_MANIFEST)


class GatePolicyPrepareTests(unittest.TestCase):
    def test_bootstrap_without_base_gate_uses_candidate_and_reports_head_candidate(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            base = tmp / "base"
            base.mkdir()
            (base / "policy.json").write_text(json.dumps({"schema": "fleetsec.security-policy.v1", "checkov": {"version": "3.4.17"}}), encoding="utf-8")
            candidate = tmp / "candidate"
            (candidate / "fixtures").mkdir(parents=True)
            (candidate / "policy.json").write_text(
                json.dumps(
                    {
                        "schema": "fleetsec.security-policy.v1",
                        "checkov": {"version": "3.4.17"},
                        "terraform_gate": {
                            "fixtures_manifest": "fixtures/manifest.json",
                            "wildcard_exceptions": [],
                            "tolerated_unknowns": [],
                        },
                    }
                ),
                encoding="utf-8",
            )
            (candidate / "fixtures" / "manifest.json").write_text(json.dumps({"variants": []}), encoding="utf-8")
            out = tmp / "out"
            source = gate_policy.prepare(base, candidate, out)
            self.assertEqual(source, "head-candidate")
            self.assertEqual(json.loads((out / "policy.json").read_text(encoding="utf-8"))["checkov"]["version"], "3.4.17")

    def test_candidate_additions_are_labelled_and_listed_never_base_trusted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            base, candidate = GateBaseRuleRegressionTests().build_tree(
                tmp,
                "def evaluate_plan(plan, cfg):\n    if plan['variant'] == 'sg-open':\n        return {'findings': [{'rule': 'SG_OPEN_WORLD'}]}\n    return {'findings': []}\n",
            )
            (candidate / "fixtures").mkdir(parents=True, exist_ok=True)
            (candidate / "fixtures" / "manifest.json").write_text(
                (base / "fixtures" / "manifest.json").read_text(encoding="utf-8"), encoding="utf-8"
            )
            base_policy = json.loads((base / "policy.json").read_text(encoding="utf-8"))
            candidate_policy = json.loads((base / "policy.json").read_text(encoding="utf-8"))
            exception = {
                "id": "added-exception",
                "resource_type": "aws_iam_role_policy",
                "policy_kind": "iam_policy",
                "sid": "AllowEcrAuthorizationToken",
                "effect": "Allow",
                "actions": ["ecr:GetAuthorizationToken"],
                "resources": ["*"],
                "conditions": None,
                "expected_uses": 1,
                "reason": "documented added exception",
                "source": {
                    "url": "https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_execution_IAM_role.html",
                    "section": "Amazon ECR permissions",
                },
            }
            tolerance = {
                "address": "module.security_baseline.aws_db_instance.main",
                "fields": ["kms_key_id"],
                "allow_reference": "aws_kms_key.rds.arn",
                "reason": "documented added tolerance",
            }
            candidate_policy["terraform_gate"]["wildcard_exceptions"] = [exception]
            candidate_policy["terraform_gate"]["tolerated_unknowns"] = [tolerance]
            (base / "policy.json").write_text(json.dumps(base_policy), encoding="utf-8")
            (candidate / "policy.json").write_text(json.dumps(candidate_policy), encoding="utf-8")
            metadata_path = tmp / "metadata.json"
            source = gate_policy.prepare(base, candidate, tmp / "out", metadata_out=metadata_path)
            self.assertEqual(source, "base-trusted-with-candidate-additions")
            self.assertNotEqual(source, "base-trusted")
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            self.assertEqual(metadata["policy_source"], "base-trusted-with-candidate-additions")
            self.assertEqual(metadata["added_wildcard_exceptions"][0]["id"], "added-exception")
            self.assertEqual(metadata["added_wildcard_exceptions"][0]["reason"], "documented added exception")
            self.assertEqual(
                metadata["added_wildcard_exceptions"][0]["source"]["url"],
                "https://docs.aws.amazon.com/AmazonECS/latest/developerguide/task_execution_IAM_role.html",
            )
            self.assertEqual(metadata["added_tolerated_unknowns"][0]["address"], "module.security_baseline.aws_db_instance.main")
            summary = gate_policy.render_summary(
                {
                    **metadata,
                    "gate_policy_source": "head-bootstrap",
                    "added_wildcard_exceptions": metadata["added_wildcard_exceptions"],
                    "added_tolerated_unknowns": metadata["added_tolerated_unknowns"],
                }
            )
            self.assertIn("added-exception", summary)
            self.assertIn("documented added exception", summary)
            self.assertIn("https://docs.aws.amazon.com/", summary)
            self.assertIn("module.security_baseline.aws_db_instance.main", summary)
            self.assertIn("gate_policy_source: `head-bootstrap`", summary)

    def test_base_gate_is_authoritative_and_candidate_policy_tampering_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_name:
            tmp = Path(tmp_name)
            base, candidate = GateBaseRuleRegressionTests().build_tree(
                tmp,
                "def evaluate_plan(plan, cfg):\n"
                "    if plan['variant'] == 'sg-open':\n"
                "        return {'findings': [{'rule': 'SG_OPEN_WORLD'}]}\n"
                "    return {'findings': []}\n",
            )
            (candidate / "fixtures").mkdir(parents=True, exist_ok=True)
            (candidate / "fixtures" / "manifest.json").write_text(
                (base / "fixtures" / "manifest.json").read_text(encoding="utf-8"), encoding="utf-8"
            )
            policy = json.loads((base / "policy.json").read_text(encoding="utf-8"))
            policy["terraform_gate"]["wildcard_exceptions"] = [
                {
                    "id": "base-exception",
                    "resource_type": "aws_kms_key",
                    "policy_kind": "key_policy",
                    "sid": "KeyAdministration",
                    "effect": "Allow",
                    "actions": ["kms:*"],
                    "resources": ["*"],
                    "conditions": None,
                    "expected_uses": 2,
                }
            ]
            (base / "policy.json").write_text(json.dumps(policy), encoding="utf-8")
            tampered = json.loads((base / "policy.json").read_text(encoding="utf-8"))
            tampered["terraform_gate"]["wildcard_exceptions"] = []
            (candidate / "policy.json").write_text(json.dumps(tampered), encoding="utf-8")
            with self.assertRaises(common.PipelineError):
                gate_policy.prepare(base, candidate, tmp / "out")
            (candidate / "policy.json").write_text(json.dumps(policy), encoding="utf-8")
            source = gate_policy.prepare(base, candidate, tmp / "out")
            self.assertEqual(source, "base-trusted")


if __name__ == "__main__":
    unittest.main()
