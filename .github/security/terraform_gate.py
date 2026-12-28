#!/usr/bin/env python3
"""Gate over a Terraform plan (terraform show -json) for the block 4a security baseline.

The gate fails on any security group that admits 0.0.0.0/0 or ::/0, a default security group
with rules, wildcard IAM actions/resources not listed as explicit exceptions, AdministratorAccess,
a key policy with Principal AWS "*", unknown security values without a documented tolerance, and
missing or weakened baseline controls.
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import PipelineError, atomic_write_json, load_policy, make_finding, make_report  # noqa: E402
from terraform_gate_fixtures import build_plan  # noqa: E402

TOOL = "terraform-gate"
TOOL_VERSION = "terraform-gate-1"

# Security-relevant arguments per resource type; an unknown value in one of these fails the gate
# unless the plan matches a documented tolerance in policy.
SECURITY_FIELDS: dict[str, list[str]] = {
    "aws_security_group": ["ingress", "egress"],
    "aws_default_security_group": ["ingress", "egress"],
    "aws_security_group_rule": ["cidr_blocks", "ipv6_cidr_blocks", "from_port", "to_port", "protocol"],
    "aws_vpc_security_group_ingress_rule": ["cidr_ipv4", "cidr_ipv6", "from_port", "to_port", "ip_protocol"],
    "aws_vpc_security_group_egress_rule": ["cidr_ipv4", "cidr_ipv6", "from_port", "to_port", "ip_protocol"],
    "aws_network_acl": ["ingress", "egress"],
    "aws_iam_role": ["assume_role_policy", "managed_policy_arns"],
    "aws_iam_role_policy": ["policy"],
    "aws_iam_policy": ["policy"],
    "aws_iam_role_policy_attachment": ["policy_arn"],
    "aws_iam_policy_attachment": ["policy_arn"],
    "aws_s3_bucket_policy": ["policy"],
    "aws_kms_key": ["policy", "enable_key_rotation"],
    "aws_iam_account_password_policy": [
        "minimum_password_length",
        "max_password_age",
        "password_reuse_prevention",
    ],
    "aws_s3_account_public_access_block": [
        "block_public_acls",
        "block_public_policy",
        "ignore_public_acls",
        "restrict_public_buckets",
    ],
    "aws_s3_bucket_public_access_block": [
        "block_public_acls",
        "block_public_policy",
        "ignore_public_acls",
        "restrict_public_buckets",
    ],
    "aws_s3_bucket_server_side_encryption_configuration": ["rule"],
    "aws_cloudtrail": ["is_multi_region_trail", "enable_log_file_validation", "kms_key_id", "s3_bucket_name"],
    "aws_cloudwatch_log_group": ["kms_key_id", "retention_in_days"],
    "aws_flow_log": ["traffic_type", "log_destination_type", "log_destination", "iam_role_arn"],
}

POLICY_FIELDS: dict[str, list[tuple[str, str]]] = {
    "aws_kms_key": [("policy", "key_policy")],
    "aws_iam_role": [("assume_role_policy", "trust_policy")],
    "aws_iam_role_policy": [("policy", "iam_policy")],
    "aws_iam_policy": [("policy", "iam_policy")],
    "aws_s3_bucket_policy": [("policy", "bucket_policy")],
}


def flatten_unknown(obj: Any, prefix: str = "") -> list[str]:
    paths: list[str] = []
    if isinstance(obj, dict):
        for key, value in obj.items():
            paths.extend(flatten_unknown(value, f"{prefix}.{key}" if prefix else key))
    elif isinstance(obj, list):
        for idx, value in enumerate(obj):
            paths.extend(flatten_unknown(value, f"{prefix}[{idx}]"))
    elif obj is True:
        paths.append(prefix)
    return paths


def top_field(path: str) -> str:
    return path.split(".", 1)[0].split("[", 1)[0]


def as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def collect_references(obj: Any) -> set[str]:
    refs: set[str] = set()
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key == "references" and isinstance(value, list):
                refs.update(str(item) for item in value)
            else:
                refs.update(collect_references(value))
    elif isinstance(obj, list):
        for item in obj:
            refs.update(collect_references(item))
    return refs


def config_map(plan: dict) -> dict[str, dict]:
    out: dict[str, dict] = {}

    def walk(module: dict, prefix: str) -> None:
        for res in module.get("resources") or []:
            if isinstance(res, dict) and res.get("address"):
                out[prefix + str(res["address"])] = res
        calls = module.get("module_calls") or {}
        for name, call in calls.items():
            if isinstance(call, dict):
                walk(call.get("module") or {}, f"{prefix}module.{name}.")

    root = (plan.get("configuration") or {}).get("root_module") or {}
    walk(root, "")
    return out


def condition_matches(expected: Any, actual: Any) -> bool:
    """Match exception conditions: same operator/keys, values matched as fnmatch patterns."""
    if expected is None:
        return actual in (None, {})
    if not isinstance(expected, dict) or not isinstance(actual, dict):
        return False
    if set(expected.keys()) != set(actual.keys()):
        return False
    for operator, expected_values in expected.items():
        actual_values = actual.get(operator)
        if not isinstance(expected_values, dict) or not isinstance(actual_values, dict):
            return False
        if set(expected_values.keys()) != set(actual_values.keys()):
            return False
        for key, pattern in expected_values.items():
            if not fnmatch.fnmatchcase(str(actual_values[key]), str(pattern)):
                return False
    return True


def wildcard_in(value: str) -> bool:
    return "*" in value or "?" in value


def evaluate_plan(plan: dict, gate_cfg: dict) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    errors: list[str] = []
    tolerated_used: list[str] = []
    exception_uses: Counter[str] = Counter()

    def add(rule: str, path: str, message: str) -> None:
        findings.append({"rule": rule, "path": path, "message": message})

    if not isinstance(plan, dict) or not isinstance(plan.get("resource_changes"), list):
        return {
            "findings": [],
            "errors": ["plan JSON has no resource_changes list"],
            "tolerated_unknowns_used": [],
            "wildcard_exceptions_used": {},
            "resources_checked": 0,
            "resources_by_type": {},
        }

    resources: list[dict[str, Any]] = []
    for change in plan["resource_changes"]:
        if not isinstance(change, dict):
            continue
        after = (change.get("change") or {}).get("after")
        if after is None:
            continue
        resources.append(
            {
                "address": str(change.get("address") or ""),
                "type": str(change.get("type") or ""),
                "after": after if isinstance(after, dict) else {},
                "after_unknown": (change.get("change") or {}).get("after_unknown") or {},
            }
        )
    configs = config_map(plan)
    for res in resources:
        res["config"] = configs.get(res["address"], {})

    # ---- Unknown security values -----------------------------------------------------------
    exceptions_by_address: dict[str, list[dict]] = {}
    for entry in gate_cfg.get("tolerated_unknowns") or []:
        exceptions_by_address.setdefault(str(entry.get("address")), []).append(entry)

    tolerated_keys: set[tuple[str, str]] = set()
    for res in resources:
        fields = SECURITY_FIELDS.get(res["type"], [])
        if not fields:
            continue
        for path in flatten_unknown(res["after_unknown"]):
            field = top_field(path)
            if field not in fields:
                continue
            matched = None
            for entry in exceptions_by_address.get(res["address"], []):
                if field not in (entry.get("fields") or []):
                    continue
                expressions = (res["config"].get("expressions") or {})
                ok = True
                if entry.get("allow_reference"):
                    refs = collect_references(expressions.get(field)) if field in expressions else collect_references(expressions)
                    if str(entry["allow_reference"]) not in refs:
                        ok = False
                for arg in entry.get("require_unset_arguments") or []:
                    if arg == field and arg in expressions:
                        ok = False
                if ok:
                    matched = entry
                    break
            if matched is None:
                add(
                    "UNKNOWN_SECURITY_VALUE",
                    f"{res['address']}#{path}",
                    f"security value is unknown at plan time without a documented tolerance: {path}",
                )
            else:
                tolerated_used.append(f"{res['address']}#{field}")
                tolerated_keys.add((res["address"], field))

    # ---- Wildcard / principal / AdministratorAccess on policy documents --------------------
    exceptions = list(gate_cfg.get("wildcard_exceptions") or [])
    for res in resources:
        serialized = json.dumps(res["after"], sort_keys=True)
        if "AdministratorAccess" in serialized:
            add(
                "ADMINISTRATOR_ACCESS",
                res["address"],
                "AdministratorAccess managed policy referenced or attached in the plan",
            )
        for attr, kind in POLICY_FIELDS.get(res["type"], []):
            raw = res["after"].get(attr)
            if not isinstance(raw, str):
                continue
            try:
                document = json.loads(raw)
            except Exception:  # noqa: BLE001
                add("POLICY_UNPARSEABLE", f"{res['address']}#{attr}", f"{kind} is not valid JSON")
                continue
            statements = document.get("Statement") if isinstance(document, dict) else None
            if isinstance(statements, dict):
                statements = [statements]
            if not isinstance(statements, list):
                add("POLICY_UNPARSEABLE", f"{res['address']}#{attr}", f"{kind} has no Statement list")
                continue
            for statement in statements:
                if not isinstance(statement, dict):
                    continue
                sid = str(statement.get("Sid") or "")
                effect = str(statement.get("Effect") or "")
                principal = statement.get("Principal")
                wildcard_principal = principal == "*" or (
                    isinstance(principal, dict)
                    and any("*" in as_list(value) for value in principal.values() if isinstance(value, (str, list)))
                )
                if wildcard_principal:
                    if kind == "key_policy":
                        add(
                            "KEY_POLICY_WILDCARD_PRINCIPAL",
                            f"{res['address']}#{sid}",
                            "key policy statement uses Principal AWS \"*\"",
                        )
                    elif effect != "Deny":
                        add(
                            "WILDCARD_PRINCIPAL",
                            f"{res['address']}#{sid}",
                            "Allow statement uses a wildcard principal",
                        )
                actions = [str(a) for a in as_list(statement.get("Action"))]
                resources_list = [str(r) for r in as_list(statement.get("Resource"))]
                has_wildcard = any(wildcard_in(a) for a in actions) or any(wildcard_in(r) for r in resources_list)
                if not has_wildcard:
                    continue
                conditions = statement.get("Condition") or None
                matched = None
                for exc in exceptions:
                    if str(exc.get("resource_type")) != res["type"]:
                        continue
                    if str(exc.get("policy_kind")) != kind:
                        continue
                    if str(exc.get("sid") or "") != sid:
                        continue
                    if str(exc.get("effect") or "") != effect:
                        continue
                    if sorted(str(a) for a in exc.get("actions") or []) != sorted(actions):
                        continue
                    patterns = [str(p) for p in exc.get("resources") or []]
                    if len(patterns) != len(resources_list):
                        continue
                    if not all(
                        fnmatch.fnmatchcase(resource, pattern)
                        for resource, pattern in zip(resources_list, sorted(patterns))
                    ):
                        continue
                    if not condition_matches(exc.get("conditions"), conditions):
                        continue
                    matched = exc
                    break
                if matched is None:
                    add(
                        "WILDCARD_NOT_ALLOWED",
                        f"{res['address']}#{sid or 'nostatement'}",
                        f"wildcard in Action/Resource without an explicit exception (actions={actions}, resources={resources_list})",
                    )
                else:
                    exception_uses[str(matched.get("id"))] += 1
    for exc in exceptions:
        expected_uses = exc.get("expected_uses")
        if expected_uses is not None and exception_uses.get(str(exc.get("id")), 0) != int(expected_uses):
            add(
                "WILDCARD_EXCEPTION_MISMATCH",
                f"wildcard-exception#{exc.get('id')}",
                f"wildcard exception {exc.get('id')} expected {expected_uses} use(s) and was used {exception_uses.get(str(exc.get('id')), 0)} time(s)",
            )

    # ---- Security groups (including the VPC default security group) ------------------------
    for res in resources:
        rtype = res["type"]
        if rtype in ("aws_security_group", "aws_default_security_group"):
            for direction in ("ingress", "egress"):
                rules = res["after"].get(direction) or []
                if not isinstance(rules, list):
                    continue
                for rule in rules:
                    if not isinstance(rule, dict):
                        continue
                    cidrs = [str(c) for c in as_list(rule.get("cidr_blocks"))] + [str(c) for c in as_list(rule.get("ipv6_cidr_blocks"))]
                    if "0.0.0.0/0" in cidrs or "::/0" in cidrs:
                        add(
                            "SG_OPEN_WORLD",
                            f"{res['address']}#{direction}",
                            f"security group rule admits world ingress/egress: {cidrs}",
                        )
            if rtype == "aws_default_security_group":
                configured = res["config"].get("expressions") or {}
                has_rules = bool(res["after"].get("ingress")) or bool(res["after"].get("egress"))
                if has_rules or "ingress" in configured or "egress" in configured:
                    add(
                        "DEFAULT_SG_HAS_RULES",
                        res["address"],
                        "VPC default security group must not declare ingress or egress rules",
                    )
        if rtype in ("aws_security_group_rule", "aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_egress_rule"):
            cidrs = [str(c) for c in as_list(res["after"].get("cidr_blocks"))]
            cidrs += [str(c) for c in as_list(res["after"].get("ipv6_cidr_blocks"))]
            cidrs += [str(res["after"].get("cidr_ipv4")), str(res["after"].get("cidr_ipv6"))]
            if "0.0.0.0/0" in cidrs or "::/0" in cidrs:
                add("SG_OPEN_WORLD", res["address"], f"security group rule admits world traffic: {cidrs}")
        if rtype == "aws_network_acl" and (res["after"].get("tags") or {}).get("Tier") == "data":
            configured = res["config"].get("expressions") or {}
            if res["after"].get("ingress") or res["after"].get("egress") or "ingress" in configured or "egress" in configured:
                add("NACL_DATA_HAS_RULES", res["address"], "data tier NACL must deny all traffic (no rules)")

    # ---- Baseline control checks ------------------------------------------------------------
    if not any(
        r["type"] == "aws_iam_account_password_policy"
        and r["after"].get("minimum_password_length") == 14
        and r["after"].get("max_password_age") == 90
        and r["after"].get("password_reuse_prevention") == 24
        for r in resources
    ):
        add("PASSWORD_POLICY_WEAK", "aws_iam_account_password_policy", "IAM password policy must be 14/90/24")

    bpa_flags = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
    for r in resources:
        if r["type"] in ("aws_s3_account_public_access_block", "aws_s3_bucket_public_access_block"):
            if not all(r["after"].get(flag) is True for flag in bpa_flags):
                add("PUBLIC_ACCESS_BLOCK_INCOMPLETE", r["address"], "public access block must set all four flags true")
    if not any(r["type"] == "aws_s3_account_public_access_block" for r in resources):
        add("PUBLIC_ACCESS_BLOCK_INCOMPLETE", "aws_s3_account_public_access_block", "account public access block missing")

    for r in resources:
        if r["type"] == "aws_kms_key" and r["after"].get("enable_key_rotation") is not True:
            add("KMS_ROTATION_DISABLED", r["address"], "KMS key must enable annual rotation")

    if not any(
        r["type"] == "aws_s3_bucket_versioning"
        and (r["after"].get("versioning_configuration") or [{}])[0].get("status") == "Enabled"
        for r in resources
    ):
        add("S3_VERSIONING_MISSING", "aws_s3_bucket_versioning", "no bucket versioning Enabled in the plan")

    if not any(
        r["type"] == "aws_s3_bucket_server_side_encryption_configuration"
        and r["after"].get("rule")
        and (r["after"]["rule"][0].get("apply_server_side_encryption_by_default") or [{}])[0].get("sse_algorithm") == "aws:kms"
        and r["after"]["rule"][0].get("bucket_key_enabled") is False
        for r in resources
    ):
        add(
            "S3_SSE_MISSING",
            "aws_s3_bucket_server_side_encryption_configuration",
            "logs bucket requires SSE-KMS with bucket keys disabled",
        )

    if not any(
        r["type"] == "aws_s3_bucket_object_lock_configuration"
        and r["after"].get("rule")
        and (r["after"]["rule"][0].get("default_retention") or [{}])[0].get("mode") == "COMPLIANCE"
        and int((r["after"]["rule"][0].get("default_retention") or [{}])[0].get("days") or 0) >= 1
        for r in resources
    ):
        add("S3_OBJECT_LOCK_MISSING", "aws_s3_bucket_object_lock_configuration", "Object Lock COMPLIANCE default retention missing")

    if not any(
        r["type"] == "aws_s3_bucket_lifecycle_configuration"
        and r["after"].get("rule")
        and (r["after"]["rule"][0].get("transition") or [{}])[0].get("days") == 180
        and (r["after"]["rule"][0].get("transition") or [{}])[0].get("storage_class") == "GLACIER"
        for r in resources
    ):
        add("S3_LIFECYCLE_MISSING", "aws_s3_bucket_lifecycle_configuration", "lifecycle to Glacier at 180 days missing")

    tls_deny = False
    for r in resources:
        if r["type"] != "aws_s3_bucket_policy":
            continue
        try:
            document = json.loads(r["after"].get("policy") or "{}")
        except Exception:  # noqa: BLE001
            continue
        for statement in as_list(document.get("Statement")):
            if not isinstance(statement, dict):
                continue
            if statement.get("Effect") != "Deny":
                continue
            conditions = statement.get("Condition") or {}
            if (conditions.get("Bool") or {}).get("aws:SecureTransport") == "false":
                tls_deny = True
    if not tls_deny:
        add("S3_TLS_DENY_MISSING", "aws_s3_bucket_policy", "bucket policy must deny requests without TLS")

    for r in resources:
        if r["type"] != "aws_cloudtrail":
            continue
        problem = None
        if r["after"].get("is_multi_region_trail") is not True:
            problem = "is_multi_region_trail must be true"
        elif r["after"].get("enable_log_file_validation") is not True:
            problem = "enable_log_file_validation must be true"
        elif not r["after"].get("s3_bucket_name"):
            problem = "s3_bucket_name must be set"
        elif not r["after"].get("kms_key_id") and (r["address"], "kms_key_id") not in tolerated_keys:
            problem = "CloudTrail must be encrypted with a CMK"
        if problem:
            add("CLOUDTRAIL_HARDENING", r["address"], problem)

    flow_logs = [r for r in resources if r["type"] == "aws_flow_log"]
    dest_types = {r["after"].get("log_destination_type") for r in flow_logs}
    if not {"cloud-watch-logs", "s3"} <= dest_types or not all(r["after"].get("traffic_type") == "ALL" for r in flow_logs):
        add("FLOW_LOGS_MISSING", "aws_flow_log", "two flow logs required: cloud-watch-logs and s3, traffic_type ALL")
    else:
        for r in flow_logs:
            if r["after"].get("log_destination_type") == "cloud-watch-logs" and not r["after"].get("iam_role_arn"):
                add("FLOW_LOGS_MISSING", r["address"], "CloudWatch Logs flow log requires the Flow Logs role")
            if r["after"].get("log_destination_type") == "s3" and r["after"].get("iam_role_arn"):
                add("FLOW_LOGS_MISSING", r["address"], "S3 flow log must not use an IAM role")

    tiers: dict[str, set[str]] = {"public": set(), "app": set(), "data": set()}
    for r in resources:
        if r["type"] != "aws_subnet":
            continue
        tier = (r["after"].get("tags") or {}).get("Tier")
        if tier in tiers:
            tiers[tier].add(str(r["after"].get("availability_zone_id")))
    for tier, zones in tiers.items():
        if len(zones) < 2:
            add("SUBNET_TIER_COVERAGE", f"aws_subnet#{tier}", f"tier {tier} must span at least two Availability Zone IDs")

    route_tables = {r["address"]: r for r in resources if r["type"] == "aws_route_table"}
    for r in resources:
        if r["type"] != "aws_route":
            continue
        refs = collect_references(r["config"].get("expressions"))
        if not any(ref.startswith("aws_internet_gateway") for ref in refs):
            continue
        table_refs = [
            ref for ref in collect_references((r["config"].get("expressions") or {}).get("route_table_id"))
            if ".id" in ref
        ]
        prefix = r["address"].split("aws_route.")[0]
        for ref in table_refs:
            target = prefix + ref.rsplit(".id", 1)[0]
            table = route_tables.get(target)
            tier = ((table or {}).get("after", {}).get("tags") or {}).get("Tier")
            if tier != "public":
                add(
                    "IGW_ROUTE_NOT_PUBLIC",
                    r["address"],
                    f"internet gateway route attached to non-public route table {target}",
                )

    return {
        "findings": findings,
        "errors": errors,
        "tolerated_unknowns_used": sorted(set(tolerated_used)),
        "wildcard_exceptions_used": dict(sorted(exception_uses.items())),
        "resources_checked": len(resources),
        "resources_by_type": dict(sorted(Counter(r["type"] for r in resources).items())),
    }


def load_manifest(security_dir: Path, gate_cfg: dict) -> dict:
    rel = str(gate_cfg.get("fixtures_manifest") or "fixtures/terraform-gate/manifest.json")
    path = security_dir / rel
    if not path.is_file():
        return {"variants": [], "hcl_root": None}
    return json.loads(path.read_text(encoding="utf-8"))


def run_self_check(gate_cfg: dict, manifest: dict, generated_dir: Path | None, fixture_root: Path) -> dict:
    cases: list[dict] = []
    errors: list[str] = []

    def record(name: str, expect: str, expected_rules: list[str], plan: dict, note: str, match: str = "exact") -> None:
        result = evaluate_plan(plan, gate_cfg)
        actual_rules = sorted({item["rule"] for item in result["findings"]})
        verdict = "fail" if result["findings"] or result["errors"] else "pass"
        if match == "contains":
            ok = verdict == expect and set(expected_rules) <= set(actual_rules)
        else:
            ok = verdict == expect and actual_rules == sorted(expected_rules)
        cases.append(
            {
                "case": name,
                "expect": expect,
                "match": match,
                "expected_rules": sorted(expected_rules),
                "actual_rules": actual_rules,
                "ok": ok,
                "note": note,
            }
        )
        if not ok:
            errors.append(
                f"gate fixture {name} expected {expect} ({match}) {sorted(expected_rules)} but got {verdict} {actual_rules}"
            )

    for variant in manifest.get("variants") or []:
        name = str(variant.get("name"))
        record(name, str(variant.get("expect")), list(variant.get("expected_rules") or []), build_plan(name), str(variant.get("note") or ""))

    hcl_root = manifest.get("hcl_root")
    checkov_info: dict[str, Any] = {}
    if isinstance(hcl_root, dict) and generated_dir is not None:
        plan_path = generated_dir / "port-variable-plan.json"
        checkov_path = generated_dir / "port-variable-checkov.json"
        if not plan_path.is_file():
            errors.append("missing generated plan for the port-variable HCL fixture")
        else:
            plan = json.loads(plan_path.read_text(encoding="utf-8"))
            record(
                "hcl-port-variable",
                str(hcl_root.get("expect") or "fail"),
                list(hcl_root.get("expected_rules") or []),
                plan,
                str(hcl_root.get("note") or ""),
                str(hcl_root.get("match") or "exact"),
            )
            if checkov_path.is_file():
                try:
                    checkov_info = json.loads(checkov_path.read_text(encoding="utf-8"))
                except Exception:  # noqa: BLE001
                    checkov_info = {"error": "unreadable checkov port-variable result"}
    return {"cases": cases, "errors": errors, "checkov_port_variable": checkov_info}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--security-dir", required=True)
    parser.add_argument("--output-dir", default=None)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--plan", default=None)
    parser.add_argument("--self-check", action="store_true")
    parser.add_argument("--plan-fixtures", action="store_true")
    parser.add_argument("--policy-source", default="unspecified")
    parser.add_argument("--generated-dir", default=None)
    parser.add_argument("--summary-out", default=None)
    args = parser.parse_args()

    security_dir = Path(args.security_dir).resolve()
    output_dir = Path(args.output_dir).resolve() if args.output_dir else None
    policy = load_policy(security_dir)
    gate_cfg = policy.get("terraform_gate")
    findings: list[dict[str, Any]] = []
    errors: list[str] = []
    metadata: dict[str, Any] = {"policy_source": args.policy_source, "mode": "plan"}
    status = "clean"

    try:
        if gate_cfg is None:
            raise PipelineError("policy has no terraform_gate section")
        manifest = load_manifest(security_dir, gate_cfg)
        generated_dir = Path(args.generated_dir).resolve() if args.generated_dir else None
        fixture_root = Path(__file__).resolve().parent / "fixtures" / "terraform-gate"

        if args.self_check:
            metadata["mode"] = "self-check"
            result = run_self_check(gate_cfg, manifest, generated_dir, fixture_root)
            metadata["fixtures"] = result["cases"]
            metadata["checkov_port_variable"] = result["checkov_port_variable"]
            errors.extend(result["errors"])
        else:
            if not args.plan:
                raise PipelineError("--plan is required unless --self-check is used")
            plan_path = Path(args.plan).resolve()
            if not plan_path.is_file():
                raise PipelineError(f"plan file not found: {args.plan}")
            plan = json.loads(plan_path.read_text(encoding="utf-8"))
            result = evaluate_plan(plan, gate_cfg)
            errors.extend(result["errors"])
            metadata.update(
                {
                    "resources_checked": result["resources_checked"],
                    "resources_by_type": result["resources_by_type"],
                    "tolerated_unknowns_used": result["tolerated_unknowns_used"],
                    "wildcard_exceptions_used": result["wildcard_exceptions_used"],
                }
            )
            if args.summary_out:
                atomic_write_json(
                    Path(args.summary_out),
                    {
                        "resources_checked": result["resources_checked"],
                        "resources_by_type": result["resources_by_type"],
                    },
                )
            for item in result["findings"]:
                finding = make_finding(
                    scanner=TOOL,
                    rule=item["rule"],
                    severity="HIGH",
                    path=item["path"],
                    message=item["message"],
                )
                findings.append(finding)
            if args.plan_fixtures:
                fixture_result = run_self_check(gate_cfg, manifest, generated_dir, fixture_root)
                metadata["fixtures"] = fixture_result["cases"]
                metadata["checkov_port_variable"] = fixture_result["checkov_port_variable"]
                errors.extend(fixture_result["errors"])
    except Exception as exc:  # noqa: BLE001
        errors.append(f"terraform gate failed: {type(exc).__name__}: {str(exc)[:200]}")

    if findings:
        status = "findings"
    if errors:
        status = "error"
    metadata["status"] = status
    report = make_report(
        tool=TOOL,
        tool_version=TOOL_VERSION,
        commit=args.commit,
        findings=findings,
        blocking=[f["id"] for f in findings],
        complete=not errors,
        errors=errors,
        metadata=metadata,
    )
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_json(output_dir / "report.json", report)
    summary = {
        "status": status,
        "findings": len(findings),
        "errors": len(errors),
        "resources_checked": metadata.get("resources_checked", 0),
        "fixtures": len(metadata.get("fixtures") or []),
    }
    print(json.dumps(summary, sort_keys=True))
    return 1 if findings or errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
