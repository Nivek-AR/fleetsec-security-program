#!/usr/bin/env python3
"""Unit tests for the Terraform plan gate and its fixtures."""

from __future__ import annotations

import json
import re
import sys
import unittest
from pathlib import Path

SECURITY_DIR = Path(__file__).resolve().parents[1]
REPO_ROOT = SECURITY_DIR.parents[1]
sys.path.insert(0, str(SECURITY_DIR))

import common  # noqa: E402
import evaluate_core  # noqa: E402
import terraform_gate  # noqa: E402
import terraform_gate_fixtures as fixtures  # noqa: E402


class TerraformGateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = common.load_policy(SECURITY_DIR)
        self.gate_cfg = self.policy["terraform_gate"]
        self.manifest = json.loads(
            (SECURITY_DIR / self.gate_cfg["fixtures_manifest"]).read_text(encoding="utf-8")
        )

    def test_positive_plan_is_clean_with_expected_exception_usage(self) -> None:
        result = terraform_gate.evaluate_plan(fixtures.build_plan("positive"), self.gate_cfg)
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["errors"], [])
        self.assertEqual(
            result["wildcard_exceptions_used"],
            {
                "iam-cloudtrail-log-streams": 1,
                "iam-ecs-ecr-authorization-token": 1,
                "iam-ecs-log-streams": 1,
                "iam-flow-logs-describe-groups": 1,
                "iam-flow-logs-log-streams": 1,
                "kms-key-administration": 2,
                "kms-key-administration-4b": 5,
                "kms-key-administration-4c": 1,
                "kms-sns-cloudwatch-alarm-generate-data-key": 1,
                "kms-sns-eventbridge-generate-data-key": 1,
                "s3-cloudtrail-write": 1,
                "s3-config-delivery-write": 1,
                "s3-deny-insecure-transport": 1,
                "s3-forensic-deny-insecure-transport": 1,
                "s3-forensic-deny-version-deletion": 1,
                "s3-vended-logs-delivery-write": 1,
            },
        )
        self.assertIn("module.security_baseline.aws_cloudtrail.main#kms_key_id", result["tolerated_unknowns_used"])
        self.assertNotIn("module.security_baseline.aws_kms_key_policy.s3#policy", result["tolerated_unknowns_used"])
        self.assertNotIn("aws_kms_key_policy", result["resources_by_type"])
        self.assertGreater(result["resources_checked"], 30)

    def test_for_each_keys_and_indexed_references_resolve_by_key(self) -> None:
        plan = {
            "variables": {"account_id": {"value": fixtures.ACCOUNT}, "aws_region": {"value": fixtures.REGION}},
            "resource_changes": [
                {
                    "address": f'module.m.aws_subnet.by_key["{key}"]',
                    "type": "aws_subnet",
                    "name": "by_key",
                    "index": key,
                    "change": {"actions": ["create"], "after": {}, "after_unknown": {}},
                }
                for key in ("a", "b")
            ]
            + [
                {
                    "address": 'module.m.aws_route_table_association.by_key["a"]',
                    "type": "aws_route_table_association",
                    "name": "by_key",
                    "index": "a",
                    "change": {"actions": ["create"], "after": {}, "after_unknown": {}},
                },
                {
                    "address": "module.m.aws_route_table.main",
                    "type": "aws_route_table",
                    "name": "main",
                    "change": {"actions": ["create"], "after": {}, "after_unknown": {}},
                },
            ],
            "configuration": {
                "root_module": {
                    "module_calls": {
                        "m": {
                            "module": {
                                "resources": [
                                    {
                                        "address": "aws_subnet.by_key",
                                        "type": "aws_subnet",
                                        "name": "by_key",
                                        "for_each_expression": {"references": ["var.az_ids"]},
                                        "expressions": {},
                                    },
                                    {
                                        "address": "aws_route_table.main",
                                        "type": "aws_route_table",
                                        "name": "main",
                                        "expressions": {},
                                    },
                                    {
                                        "address": "aws_route_table_association.by_key",
                                        "type": "aws_route_table_association",
                                        "name": "by_key",
                                        "for_each_expression": {"references": ["var.az_ids"]},
                                        "expressions": {
                                            "subnet_id": {
                                                "references": [
                                                    "aws_subnet.by_key[each.key].id",
                                                    "aws_subnet.by_key",
                                                    "each.key",
                                                ]
                                            },
                                            "route_table_id": {
                                                "references": ["aws_route_table.main.id", "aws_route_table.main"]
                                            },
                                        },
                                    },
                                ]
                            }
                        }
                    }
                }
            },
        }
        findings: list[dict] = []
        model = terraform_gate.PlanModel(plan, lambda rule, path, message: findings.append({"rule": rule}))
        resolver = terraform_gate.Resolver(model)
        owner = model.instances['module.m.aws_route_table_association.by_key["a"]']
        self.assertEqual(
            resolver.single(owner, "subnet_id"),
            'module.m.aws_subnet.by_key["a"]',
        )
        self.assertEqual(
            resolver.single(owner, "route_table_id"),
            "module.m.aws_route_table.main",
        )
        self.assertEqual(findings, [])

    def test_unresolved_relation_reference_fails(self) -> None:
        plan = fixtures.build_plan("positive")
        module = plan["configuration"]["root_module"]["module_calls"]["security_baseline"]["module"]
        for resource in module["resources"]:
            if resource["address"] == "aws_route_table_association.app":
                resource["expressions"]["route_table_id"] = {"constant_value": "aws_route_table.app.id"}
        result = terraform_gate.evaluate_plan(plan, self.gate_cfg)
        self.assertIn("RELATION_UNRESOLVED", {item["rule"] for item in result["findings"]})

    def test_every_declared_fixture_matches_its_exact_expected_rules(self) -> None:
        self.assertGreaterEqual(len(self.manifest["variants"]), 15)
        for variant in self.manifest["variants"]:
            with self.subTest(variant=variant["name"]):
                result = terraform_gate.evaluate_plan(fixtures.build_plan(variant["name"]), self.gate_cfg)
                actual = sorted({item["rule"] for item in result["findings"]})
                self.assertEqual(actual, sorted(variant["expected_rules"]))

    def test_every_gate_rule_has_a_negative_fixture_with_exact_expected_rules(self) -> None:
        source = (SECURITY_DIR / "terraform_gate.py").read_text(encoding="utf-8")
        defined_rules = set(re.findall(r'add\(\s*"([A-Z][A-Z0-9_]+)"', source))
        self.assertTrue(defined_rules)
        triggered: dict[str, list[str]] = {}
        for variant in self.manifest["variants"]:
            if variant["expect"] != "fail":
                continue
            result = terraform_gate.evaluate_plan(fixtures.build_plan(variant["name"]), self.gate_cfg)
            actual = sorted({item["rule"] for item in result["findings"]})
            self.assertEqual(actual, sorted(variant["expected_rules"]), variant["name"])
            self.assertTrue(actual, variant["name"])
            for rule in actual:
                triggered.setdefault(rule, []).append(variant["name"])
        missing = sorted(defined_rules - set(triggered))
        self.assertEqual(missing, [], f"gate rules without a negative fixture: {missing}")

    def test_sg_inline_invariant_is_always_active_without_a_switch(self) -> None:
        # A base-like policy (without the managed aws_security_group tolerances, only the base
        # default-SG tolerance) used to disable the invariant through the retired
        # sg_inline_invariant_enabled switch. All five negatives must still fail with the rule.
        base_like = dict(self.gate_cfg)
        base_like["tolerated_unknowns"] = [
            entry
            for entry in self.gate_cfg["tolerated_unknowns"]
            if not (
                ".aws_security_group." in str(entry.get("address") or "")
                and {"ingress", "egress"} <= set(entry.get("fields") or [])
                and {"ingress", "egress"} <= set(entry.get("require_unset_arguments") or [])
            )
        ]
        self.assertTrue(
            any(
                str(entry.get("address") or "") == "module.security_baseline.aws_default_security_group.default"
                for entry in base_like["tolerated_unknowns"]
            )
        )
        negatives = [
            "sg-separate-rule-inline-ingress-empty",
            "sg-separate-rule-inline-egress-empty",
            "sg-separate-rule-inline-ingress-populated",
            "sg-separate-rule-inline-egress-populated",
            "sg-rule-resource-inline-empty",
        ]
        for name in negatives:
            with self.subTest(variant=name):
                result = terraform_gate.evaluate_plan(fixtures.build_plan(name), base_like)
                self.assertIn(
                    "SG_INLINE_WITH_SEPARATE_RULES",
                    {item["rule"] for item in result["findings"]},
                )

    def test_cloudfront_prefix_list_invariant_covers_every_rule_form(self) -> None:
        variants = {str(v["name"]): v for v in self.manifest["variants"]}
        expected = {
            "cloudfront-prefix-inline-allowed": "pass",
            "cloudfront-prefix-sg-rule-allowed": "pass",
            "cloudfront-prefix-ingress-rule-allowed": "pass",
            "cloudfront-prefix-egress-rule-non-cloudfront-allowed": "pass",
            "cloudfront-prefix-inline-misuse": "fail",
            "cloudfront-prefix-sg-rule-misuse": "fail",
            "cloudfront-prefix-ingress-rule-misuse": "fail",
            "cloudfront-prefix-egress-rule-misuse": "fail",
        }
        for name, expect in expected.items():
            with self.subTest(variant=name):
                self.assertIn(name, variants)
                self.assertEqual(str(variants[name]["expect"]), expect)
                if expect == "fail":
                    self.assertEqual(
                        sorted(variants[name]["expected_rules"]), ["CLOUDFRONT_PREFIX_LIST_NOT_ALLOWED"]
                    )

    def test_port_variable_plan_fails_gate_even_though_checkov_misses_it(self) -> None:
        # terraform_gate_fixtures "port-variable" mirrors the resolved plan of the committed HCL root.
        result = terraform_gate.evaluate_plan(fixtures.build_plan("port-variable"), self.gate_cfg)
        rules = {item["rule"] for item in result["findings"]}
        self.assertEqual(rules, {"SG_OPEN_WORLD"})
        checkov = self.manifest["hcl_root"]
        self.assertEqual(checkov["expected_rules"], ["SG_OPEN_WORLD"])
        self.assertIn("Checkov", checkov["note"])

    def test_unknown_security_value_requires_tolerance_and_reference(self) -> None:
        plan = fixtures.build_plan("positive")
        for change in plan["resource_changes"]:
            if change["type"] == "aws_cloudtrail":
                for res in plan["configuration"]["root_module"]["module_calls"]["security_baseline"]["module"]["resources"]:
                    if res["address"] == "aws_cloudtrail.main":
                        res["expressions"]["kms_key_id"] = {"references": ["aws_kms_key.logs.arn", "aws_kms_key.logs"]}
        result = terraform_gate.evaluate_plan(plan, self.gate_cfg)
        rules = {item["rule"] for item in result["findings"]}
        # The tolerance only accepts the documented CMK reference, so the plan also loses the
        # CloudTrail CMK evidence and trips CLOUDTRAIL_HARDENING.
        self.assertEqual(rules, {"UNKNOWN_SECURITY_VALUE", "CLOUDTRAIL_HARDENING"})

    def test_unknown_security_value_without_tolerance_fails(self) -> None:
        plan = fixtures.build_plan("positive")
        for change in plan["resource_changes"]:
            if change["type"] == "aws_kms_key":
                change["change"]["after_unknown"]["policy"] = True
        result = terraform_gate.evaluate_plan(plan, self.gate_cfg)
        self.assertIn("UNKNOWN_SECURITY_VALUE", {item["rule"] for item in result["findings"]})

    def test_key_policy_wildcard_principal_uses_specific_rule(self) -> None:
        result = terraform_gate.evaluate_plan(fixtures.build_plan("key-policy-wildcard-principal"), self.gate_cfg)
        rules = sorted({item["rule"] for item in result["findings"]})
        self.assertEqual(rules, ["KEY_POLICY_WILDCARD_PRINCIPAL"])

    def test_administrator_access_detected_on_policy_arn(self) -> None:
        result = terraform_gate.evaluate_plan(fixtures.build_plan("administrator-access"), self.gate_cfg)
        self.assertEqual({item["rule"] for item in result["findings"]}, {"ADMINISTRATOR_ACCESS"})

    def test_wildcard_exception_must_be_used_exact_times(self) -> None:
        result = terraform_gate.evaluate_plan(fixtures.build_plan("tls-deny-missing"), self.gate_cfg)
        rules = sorted({item["rule"] for item in result["findings"]})
        self.assertEqual(rules, ["S3_TLS_DENY_MISSING", "WILDCARD_EXCEPTION_MISMATCH"])

    def test_plan_without_resource_changes_is_an_error(self) -> None:
        result = terraform_gate.evaluate_plan({}, self.gate_cfg)
        self.assertTrue(result["errors"])

    def test_guardduty_forward_trust_allows_only_exact_cross_region_rule_arns(self) -> None:
        ctx = terraform_gate.PlanContext(
            {
                "variables": {
                    "account_id": {"value": fixtures.ACCOUNT},
                    "aws_region": {"value": fixtures.REGION},
                    "name_prefix": {"value": fixtures.PREFIX},
                }
            }
        )
        expected = terraform_gate._guardduty_forward_rule_arns(ctx)
        self.assertEqual(len(expected), 16)
        statement = {
            "Sid": "GuardDutyEventsForwardAssumeRole",
            "Effect": "Allow",
            "Principal": {"Service": "events.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {
                "StringEquals": {"aws:SourceAccount": fixtures.ACCOUNT},
                "ArnEquals": {"aws:SourceArn": expected},
            },
        }
        findings: list[str] = []
        terraform_gate.validate_condition_arns(
            "module.security_baseline.aws_iam_role.guardduty_forward",
            "aws_iam_role",
            "trust_policy",
            "GuardDutyEventsForwardAssumeRole",
            statement,
            ctx,
            lambda rule, path, message: findings.append(rule),
        )
        self.assertEqual(findings, [])
        self.assertTrue(terraform_gate._guardduty_forward_trust_context(statement, "aws_iam_role", "trust_policy", ctx))
        wrong = json.loads(json.dumps(statement))
        wrong["Condition"]["ArnEquals"]["aws:SourceArn"] = expected[:-1] + [
            "arn:aws:events:us-east-1:111122223333:rule/fleetsec-staging-guardduty-high-forward"
        ]
        wrong_findings: list[str] = []
        terraform_gate.validate_condition_arns(
            "module.security_baseline.aws_iam_role.guardduty_forward",
            "aws_iam_role",
            "trust_policy",
            "GuardDutyEventsForwardAssumeRole",
            wrong,
            ctx,
            lambda rule, path, message: wrong_findings.append(rule),
        )
        self.assertIn("ARN_CONDITION_MISMATCH", wrong_findings)
        self.assertFalse(terraform_gate._guardduty_forward_trust_context(wrong, "aws_iam_role", "trust_policy", ctx))
        extra = json.loads(json.dumps(statement))
        extra["Condition"]["StringLike"] = {"aws:SourceArn": "*"}
        self.assertFalse(terraform_gate._guardduty_forward_trust_context(extra, "aws_iam_role", "trust_policy", ctx))
        wildcard = json.loads(json.dumps(statement))
        wildcard["Condition"]["ArnEquals"]["aws:SourceArn"] = [
            "arn:aws:events:*:111122223333:rule/fleetsec-staging-guardduty-high-forward"
        ]
        self.assertFalse(terraform_gate._guardduty_forward_trust_context(wildcard, "aws_iam_role", "trust_policy", ctx))

    def test_arn_pattern_contexts_require_the_complete_official_statement(self) -> None:
        cases = {
            "logs-pattern-iam-policy": ["ARN_WILDCARD_NOT_ALLOWED"],
            "logs-pattern-other-principal": ["ARN_WILDCARD_NOT_ALLOWED"],
            "flow-logs-trust-other-principal": ["FLOW_LOGS_TRUST_POLICY"],
            "delivery-source-account-extra": ["ARN_WILDCARD_NOT_ALLOWED"],
            "delivery-extra-condition": ["ARN_WILDCARD_NOT_ALLOWED"],
            "delivery-invalid-action": ["ARN_WILDCARD_NOT_ALLOWED"],
            "delivery-key-policy-resource": ["ARN_WILDCARD_NOT_ALLOWED"],
            "bucket-acl-extra-condition": ["ARN_WILDCARD_NOT_ALLOWED"],
        }
        for name, expected in cases.items():
            with self.subTest(variant=name):
                result = terraform_gate.evaluate_plan(fixtures.build_plan(name), self.gate_cfg)
                self.assertEqual(sorted({item["rule"] for item in result["findings"]}), expected)

    def test_not_elements_and_statement_shape_are_enforced_in_every_policy(self) -> None:
        cases = {
            "not-action-allow": ["NOT_ACTION_NOT_ALLOWED"],
            "not-resource-allow": ["NOT_RESOURCE_NOT_ALLOWED"],
            "not-principal-allow": ["POLICY_UNPARSEABLE"],
            "mutually-exclusive-action": ["POLICY_UNPARSEABLE"],
            "mutually-exclusive-resource": ["POLICY_UNPARSEABLE"],
            "mutually-exclusive-principal": ["POLICY_UNPARSEABLE"],
            "not-principal-deny-identity": ["NOT_PRINCIPAL_NOT_ALLOWED"],
            "not-principal-deny-trust": ["NOT_PRINCIPAL_NOT_ALLOWED"],
            "not-principal-deny-key-policy": ["NOT_PRINCIPAL_NOT_ALLOWED"],
            "statement-non-object-element": ["POLICY_UNPARSEABLE"],
            "statement-empty-list": ["POLICY_UNPARSEABLE"],
            "statement-not-object": ["POLICY_UNPARSEABLE"],
        }
        for name, expected in cases.items():
            with self.subTest(variant=name):
                result = terraform_gate.evaluate_plan(fixtures.build_plan(name), self.gate_cfg)
                self.assertEqual(sorted({item["rule"] for item in result["findings"]}), expected)
        allowed = terraform_gate.evaluate_plan(fixtures.build_plan("positive-not-elements"), self.gate_cfg)
        self.assertEqual(allowed["findings"], [])

    def test_non_object_statement_does_not_hide_valid_statement_findings(self) -> None:
        plan = fixtures.build_plan("statement-non-object-element")
        for change in plan["resource_changes"]:
            if change["address"] == "module.security_baseline.aws_iam_policy.extra":
                policy = json.loads(change["change"]["after"]["policy"])
                policy["Statement"][0]["Resource"] = "*"
                change["change"]["after"]["policy"] = json.dumps(policy, sort_keys=True)
        result = terraform_gate.evaluate_plan(plan, self.gate_cfg)
        self.assertEqual(
            sorted({item["rule"] for item in result["findings"]}),
            ["POLICY_UNPARSEABLE", "WILDCARD_NOT_ALLOWED"],
        )

    def test_self_check_runs_all_variants_without_generated_plan(self) -> None:
        manifest = terraform_gate.load_manifest(SECURITY_DIR, self.gate_cfg)
        result = terraform_gate.run_self_check(self.gate_cfg, manifest, None, SECURITY_DIR)
        self.assertEqual(result["errors"], [])
        self.assertEqual(len(result["cases"]), len(self.manifest["variants"]))

    def test_gate_report_is_accepted_by_policy_evaluator(self) -> None:
        result = terraform_gate.evaluate_plan(fixtures.build_plan("positive"), self.gate_cfg)
        report = common.make_report(
            tool="terraform-gate",
            tool_version=terraform_gate.TOOL_VERSION,
            commit="a" * 40,
            findings=[],
            blocking=[],
            complete=True,
            errors=result["errors"],
            metadata={
                "status": "clean",
                "resources_checked": result["resources_checked"],
                "policy_source": "base-trusted",
                "gate_policy_source": "base",
                "policy_additions": {"wildcard_exceptions": [], "tolerated_unknowns": []},
            },
        )
        self.assertIs(
            evaluate_core.validate_trusted_report(
                {"tool": "terraform-gate"},
                report,
                "a" * 40,
                self.policy,
                security_dir=SECURITY_DIR,
            ),
            report,
        )
        self.assertTrue((REPO_ROOT / "modules/security-baseline/versions.tf").is_file())


if __name__ == "__main__":
    unittest.main()
