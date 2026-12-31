#!/usr/bin/env python3
"""Gate over a Terraform plan (terraform show -json) for the block 4a security baseline.

The gate resolves each plan instance to its configuration and resolves resource references
considering count/for_each addressing (indices, keys, count.index, each.key, indexed
references and splats). It fails on any action other than create, unresolved relations,
open security groups, default security group rules or absence, data NACL rules/missing/wrong
associations, explicit routes in private route tables, wildcard policies outside the explicit
exceptions, missing or weakened baseline controls, and ARN conditions that do not match the
plan's own account/region values.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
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
    "aws_vpc_security_group_ingress_rule": [
        "cidr_ipv4",
        "cidr_ipv6",
        "from_port",
        "to_port",
        "ip_protocol",
        "security_group_id",
        "referenced_security_group_id",
        "prefix_list_id",
    ],
    "aws_vpc_security_group_egress_rule": [
        "cidr_ipv4",
        "cidr_ipv6",
        "from_port",
        "to_port",
        "ip_protocol",
        "security_group_id",
        "referenced_security_group_id",
        "prefix_list_id",
    ],
    "aws_network_acl": ["ingress", "egress"],
    "aws_iam_role": ["assume_role_policy", "managed_policy_arns"],
    "aws_iam_role_policy": ["policy"],
    "aws_iam_policy": ["policy"],
    "aws_iam_role_policy_attachment": ["policy_arn"],
    "aws_iam_policy_attachment": ["policy_arn"],
    "aws_s3_bucket_policy": ["policy"],
    "aws_kms_key": ["policy", "enable_key_rotation"],
    "aws_kms_key_policy": ["policy"],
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
    "aws_db_instance": [
        "kms_key_id",
        "performance_insights_kms_key_id",
        "master_user_secret_kms_key_id",
        "vpc_security_group_ids",
        "monitoring_role_arn",
        "storage_encrypted",
        "publicly_accessible",
        "multi_az",
        "deletion_protection",
        "backup_retention_period",
    ],
    "aws_db_subnet_group": ["subnet_ids"],
    "aws_secretsmanager_secret_rotation": ["secret_id", "rotation_lambda_arn"],
    "aws_secretsmanager_secret": ["kms_key_id"],
    "aws_ecr_repository": ["encryption_configuration"],
    "aws_dynamodb_table": ["server_side_encryption", "deletion_protection_enabled"],
    "aws_ecs_task_definition": ["container_definitions", "execution_role_arn", "task_role_arn"],
    "aws_acm_certificate": ["domain_name", "validation_method", "subject_alternative_names"],
    "aws_route53_record": ["zone_id", "name", "type", "records"],
    "aws_acm_certificate_validation": ["certificate_arn", "validation_record_fqdns"],
    "aws_lb": [
        "internal",
        "security_groups",
        "subnets",
        "enable_deletion_protection",
        "drop_invalid_header_fields",
        "xff_header_processing_mode",
        "load_balancer_type",
        "scheme",
    ],
    "aws_lb_listener": [
        "port",
        "protocol",
        "ssl_policy",
        "certificate_arn",
        "default_action",
        "load_balancer_arn",
    ],
    "aws_lb_target_group": ["port", "protocol", "target_type", "vpc_id", "health_check"],
    "aws_ecs_service": [
        "cluster",
        "task_definition",
        "launch_type",
        "platform_version",
        "desired_count",
        "enable_execute_command",
        "deployment_maximum_percent",
        "deployment_minimum_healthy_percent",
        "health_check_grace_period_seconds",
        "network_configuration",
        "load_balancer",
    ],
}

POLICY_FIELDS: dict[str, list[tuple[str, str]]] = {
    "aws_kms_key": [("policy", "key_policy")],
    "aws_iam_role": [("assume_role_policy", "trust_policy")],
    "aws_iam_role_policy": [("policy", "iam_policy")],
    "aws_iam_policy": [("policy", "iam_policy")],
    "aws_s3_bucket_policy": [("policy", "bucket_policy")],
}

ADDRESS_KEY_RE = re.compile(r"^(?P<base>.+)\[(?P<key>\d+|\"(?:[^\"\\]|\\.)*\")\]$")
ARN_RE = re.compile(
    r"^arn:(?P<partition>[^:]+):(?P<service>[^:]*):(?P<region>[^:]*):(?P<account>[^:]*):(?P<resource>.+)$"
)
TEMPLATE_RE = re.compile(r"\{([a-z0-9_]+)\}")
BPA_FLAGS = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
SUBNET_TIERS = ("public", "app", "data")
OPEN_CIDRS = ("0.0.0.0/0", "::/0")
APPROVED_GATEWAY_SERVICES = ("s3", "dynamodb")
DEFAULT_GUARDDUTY_REGIONS = (
    "ap-northeast-1",
    "ap-northeast-2",
    "ap-northeast-3",
    "ap-south-1",
    "ap-southeast-1",
    "ap-southeast-2",
    "ca-central-1",
    "eu-central-1",
    "eu-north-1",
    "eu-west-1",
    "eu-west-2",
    "eu-west-3",
    "sa-east-1",
    "us-east-1",
    "us-east-2",
    "us-west-1",
    "us-west-2",
)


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


def wildcard_in(value: str) -> bool:
    return "*" in value or "?" in value


def parse_arn(value: str) -> dict[str, str] | None:
    match = ARN_RE.match(value)
    if not match:
        return None
    return match.groupdict()


def split_address(address: str) -> tuple[str, Any]:
    match = ADDRESS_KEY_RE.match(address)
    if not match:
        return address, None
    raw = match.group("key")
    key: Any = int(raw) if raw.isdigit() else json.loads(raw)
    return match.group("base"), key


def parse_statements(document: Any) -> list[Any] | None:
    statements = document.get("Statement") if isinstance(document, dict) else None
    if isinstance(statements, dict):
        return [statements]
    if isinstance(statements, list) and statements:
        return statements
    return None


def extract_variables(plan: dict) -> dict[str, Any]:
    values: dict[str, Any] = {}
    variables = plan.get("variables")
    if isinstance(variables, dict):
        for name, entry in variables.items():
            if isinstance(entry, dict) and "value" in entry:
                values[name] = entry["value"]
            else:
                values[name] = entry
    root = (plan.get("configuration") or {}).get("root_module") or {}
    for name, spec in (root.get("variables") or {}).items():
        if name not in values and isinstance(spec, dict) and "default" in spec:
            values[name] = spec["default"]
    for call in (root.get("module_calls") or {}).values():
        if not isinstance(call, dict):
            continue
        module = call.get("module") or {}
        for name, spec in (module.get("variables") or {}).items():
            if name not in values and isinstance(spec, dict) and "default" in spec:
                values[name] = spec["default"]
    return values


class PlanContext:
    """Values built from the plan itself: account, region, partition and module-built ARNs."""

    def __init__(self, plan: dict) -> None:
        self.variables = extract_variables(plan)
        self.partition = "aws"
        self.region = str(self.variables.get("aws_region") or self.variables.get("region") or "")
        self.account_id = str(self.variables.get("account_id") or "")
        self.name_prefix = str(self.variables.get("name_prefix") or "")
        self.templates = self._build_templates()

    def _build_templates(self) -> dict[str, str]:
        partition = self.partition
        region = self.region
        account = self.account_id
        prefix = self.name_prefix
        logs_bucket_name = f"{prefix}-logs"
        flow_log_group_name = f"/{prefix}/vpc-flow-logs"
        trail_name = f"{prefix}-trail"
        flow_logs_role_name = f"{prefix}-vpc-flow-logs"
        logs_bucket_arn = f"arn:{partition}:s3:::{logs_bucket_name}"
        forensic_bucket_name = f"{prefix}-forensic"
        forensic_bucket_arn = f"arn:{partition}:s3:::{forensic_bucket_name}"
        trail_arn = f"arn:{partition}:cloudtrail:{region}:{account}:trail/{trail_name}"
        flow_log_group_arn = f"arn:{partition}:logs:{region}:{account}:log-group:{flow_log_group_name}"
        rds_log_group_name = f"/aws/rds/instance/{prefix}-pg/postgresql"
        ecs_task_log_group_name = f"/{prefix}/ecs/app"
        ecs_exec_log_group_name = f"/{prefix}/ecs/exec"
        ecr_repository_name = f"{prefix}-api"
        dynamodb_table_name = f"{prefix}-rate-limits"
        return {
            "partition": partition,
            "region": region,
            "aws_region": region,
            "account_id": account,
            "name_prefix": prefix,
            "logs_bucket_name": logs_bucket_name,
            "logs_bucket_arn": logs_bucket_arn,
            "forensic_bucket_name": forensic_bucket_name,
            "forensic_bucket_arn": forensic_bucket_arn,
            "flow_log_group_name": flow_log_group_name,
            "flow_log_group_arn": flow_log_group_arn,
            "trail_name": trail_name,
            "trail_arn": trail_arn,
            "flow_logs_role_name": flow_logs_role_name,
            "flow_logs_role_arn": f"arn:{partition}:iam::{account}:role/{flow_logs_role_name}",
            "account_root_arn": f"arn:{partition}:iam::{account}:root",
            "logs_service_arn": f"arn:{partition}:logs:{region}:{account}:*",
            "flow_log_arn_scope": f"arn:{partition}:ec2:{region}:{account}:vpc-flow-log/*",
            "cloudtrail_context": trail_arn,
            "logs_endpoint": f"logs.{region}.amazonaws.com",
            "rds_log_group_name": rds_log_group_name,
            "rds_log_group_arn": f"arn:{partition}:logs:{region}:{account}:log-group:{rds_log_group_name}",
            "ecs_task_log_group_name": ecs_task_log_group_name,
            "ecs_task_log_group_arn": f"arn:{partition}:logs:{region}:{account}:log-group:{ecs_task_log_group_name}",
            "ecs_exec_log_group_arn": f"arn:{partition}:logs:{region}:{account}:log-group:{ecs_exec_log_group_name}",
            "ecr_repository_name": ecr_repository_name,
            "ecr_repository_arn": f"arn:{partition}:ecr:{region}:{account}:repository/{ecr_repository_name}",
            "dynamodb_table_name": dynamodb_table_name,
            "dynamodb_table_arn": f"arn:{partition}:dynamodb:{region}:{account}:table/{dynamodb_table_name}",
            "ecs_task_role_name": f"{prefix}-ecs-task",
            "ecs_task_role_arn": f"arn:{partition}:iam::{account}:role/{prefix}-ecs-task",
            "ecs_source_arn_scope": f"arn:{partition}:ecs:{region}:{account}:*",
            "cloudtrail_log_group_name": f"/{prefix}/cloudtrail",
            "cloudtrail_log_group_arn": f"arn:{partition}:logs:{region}:{account}:log-group:/{prefix}/cloudtrail",
            "root_login_alarm_arn": f"arn:{partition}:cloudwatch:{region}:{account}:alarm:{prefix}-cloudwatch-1-root-login-alarm",
            "iam_policy_changes_alarm_arn": f"arn:{partition}:cloudwatch:{region}:{account}:alarm:{prefix}-cloudwatch-4-iam-policy-changes-alarm",
            "security_group_changes_alarm_arn": f"arn:{partition}:cloudwatch:{region}:{account}:alarm:{prefix}-cloudwatch-10-security-group-changes-alarm",
            "disable_key_rotation_alarm_arn": f"arn:{partition}:cloudwatch:{region}:{account}:alarm:{prefix}-disable-key-rotation-alarm",
        }

    def expand(self, value: Any) -> Any:
        if isinstance(value, str):
            def replace(match: re.Match[str]) -> str:
                key = match.group(1)
                if key not in self.templates:
                    raise ValueError(f"unknown template placeholder {{{key}}}")
                return self.templates[key]

            return TEMPLATE_RE.sub(replace, value)
        if isinstance(value, list):
            return [self.expand(item) for item in value]
        if isinstance(value, dict):
            return {key: self.expand(item) for key, item in value.items()}
        return value


@dataclass
class Instance:
    address: str
    base: str
    key: Any
    type: str
    name: str
    module_prefix: str
    after: dict[str, Any]
    after_unknown: dict[str, Any]
    actions: list[str]
    config: dict[str, Any] | None = None


@dataclass
class Resolution:
    present: bool
    resolved: bool
    addresses: set[str] = field(default_factory=set)
    collection: bool = False


def load_configs(plan: dict) -> tuple[dict[str, dict], dict[str, dict[str, dict]]]:
    configs: dict[str, dict] = {}
    by_module: dict[str, dict[str, dict]] = defaultdict(dict)

    def walk(module: dict, prefix: str) -> None:
        for res in module.get("resources") or []:
            if not isinstance(res, dict) or not res.get("address"):
                continue
            relative = str(res["address"])
            full = prefix + relative
            entry = dict(res)
            entry["_full_address"] = full
            entry["_module_prefix"] = prefix
            entry["_relative_address"] = relative
            configs[full] = entry
            by_module[prefix][relative] = entry
        for name, call in (module.get("module_calls") or {}).items():
            if isinstance(call, dict):
                walk(call.get("module") or {}, f"{prefix}module.{name}.")

    root = (plan.get("configuration") or {}).get("root_module") or {}
    walk(root, "")
    return configs, dict(by_module)


class PlanModel:
    def __init__(self, plan: dict, add) -> None:
        self.plan = plan
        self.add = add
        self.context = PlanContext(plan)
        self.configs, self.configs_by_module = load_configs(plan)
        self.instances: dict[str, Instance] = {}
        self.instances_by_base: dict[str, list[Instance]] = defaultdict(list)
        self.instances_by_base_key: dict[tuple[str, Any], Instance] = {}
        self.instances_by_type: dict[str, list[Instance]] = defaultdict(list)
        self._load_instances()

    def _load_instances(self) -> None:
        for change in self.plan.get("resource_changes") or []:
            if not isinstance(change, dict):
                continue
            address = str(change.get("address") or "")
            change_body = change.get("change") if isinstance(change.get("change"), dict) else {}
            actions = [str(action) for action in (change_body.get("actions") or [])]
            if actions != ["create"]:
                self.add(
                    "NON_CREATE_ACTION",
                    address or "<unknown>",
                    f"plan action must be create only, got {actions or ['unknown']}",
                )
            after = change_body.get("after")
            if not isinstance(after, dict):
                continue
            base, key = split_address(address)
            config = self.configs.get(base)
            if config is None:
                self.add(
                    "RELATION_UNRESOLVED",
                    address,
                    f"no configuration resource found for plan address base {base}",
                )
            else:
                has_count = config.get("count_expression") is not None
                has_for_each = config.get("for_each_expression") is not None
                if isinstance(key, int) and not has_count:
                    self.add("RELATION_UNRESOLVED", address, "count index used without count configuration")
                elif isinstance(key, str) and not has_for_each:
                    self.add("RELATION_UNRESOLVED", address, "for_each key used without for_each configuration")
                elif key is None and (has_count or has_for_each):
                    self.add(
                        "RELATION_UNRESOLVED",
                        address,
                        "indexed plan instance has no count/for_each key in its address",
                    )
            if address in self.instances:
                self.add("RELATION_UNRESOLVED", address, "duplicate plan instance address")
                continue
            instance = Instance(
                address=address,
                base=base,
                key=key,
                type=str(change.get("type") or (config or {}).get("type") or ""),
                name=str(change.get("name") or (config or {}).get("name") or ""),
                module_prefix=str((config or {}).get("_module_prefix") or ""),
                after=after,
                after_unknown=change_body.get("after_unknown") or {},
                actions=actions,
                config=config,
            )
            self.instances[address] = instance
            self.instances_by_base[base].append(instance)
            self.instances_by_base_key[(base, key)] = instance
            self.instances_by_type[instance.type].append(instance)

    def by_type(self, resource_type: str) -> list[Instance]:
        return list(self.instances_by_type.get(resource_type, []))


class Resolver:
    def __init__(self, model: PlanModel) -> None:
        self.model = model
        self._field_cache: dict[tuple[str, str], Resolution] = {}
        self._single_cache: dict[tuple[str, str, bool], str | None] = {}
        self._collection_cache: dict[tuple[str, str, bool], set[str] | None] = {}

    def _parse_ref(self, owner: Instance, ref: str) -> tuple[dict, str | None, str] | None:
        candidates: list[tuple[str, dict, int]] = []
        module_configs = self.model.configs_by_module.get(owner.module_prefix, {})
        for relative, config in module_configs.items():
            if ref == relative or ref.startswith(relative + "[") or ref.startswith(relative + "."):
                candidates.append((relative, config, len(relative)))
        for full, config in self.model.configs.items():
            if ref == full or ref.startswith(full + "[") or ref.startswith(full + "."):
                candidates.append((full, config, len(full)))
        if not candidates:
            return None
        base_text, config, base_len = max(candidates, key=lambda item: item[2])
        rest = ref[base_len:]
        index_expr: str | None = None
        if rest.startswith("["):
            end = rest.find("]")
            if end == -1:
                return None
            index_expr = rest[1:end].strip()
            rest = rest[end + 1:]
        if rest.startswith("."):
            rest = rest[1:]
        return config, index_expr, rest

    def _eval_index(self, owner: Instance, config: dict, index_expr: str) -> Any | None:
        if re.fullmatch(r"\d+", index_expr):
            key: Any = int(index_expr)
        elif re.fullmatch(r'"(?:[^"\\]|\\.)*"', index_expr):
            key = json.loads(index_expr)
        elif index_expr == "count.index":
            if not isinstance(owner.key, int) or config.get("count_expression") is None:
                return None
            key = owner.key
        elif index_expr == "each.key":
            if not isinstance(owner.key, str) or config.get("for_each_expression") is None:
                return None
            key = owner.key
        else:
            return None
        if isinstance(key, int) and config.get("count_expression") is None:
            return None
        if isinstance(key, str) and config.get("for_each_expression") is None:
            return None
        return key

    def field(self, owner: Instance, field_name: str) -> Resolution:
        cache_key = (owner.address, field_name)
        if cache_key in self._field_cache:
            return self._field_cache[cache_key]
        if owner.config is None:
            resolution = Resolution(present=False, resolved=False)
            self._field_cache[cache_key] = resolution
            return resolution
        expressions = owner.config.get("expressions") or {}
        if field_name not in expressions:
            resolution = Resolution(present=False, resolved=True)
            self._field_cache[cache_key] = resolution
            return resolution
        refs = collect_references(expressions.get(field_name))
        grouped: dict[str, list[tuple[str | None, str, dict]]] = {}
        for ref in refs:
            parsed = self._parse_ref(owner, ref)
            if parsed is None:
                continue
            config, index_expr, _attr = parsed
            full = config["_full_address"]
            grouped.setdefault(full, []).append((index_expr, ref, config))
        if not grouped:
            self.model.add(
                "RELATION_UNRESOLVED",
                f"{owner.address}#{field_name}",
                "configuration field has no resolvable resource reference",
            )
            resolution = Resolution(present=True, resolved=False)
            self._field_cache[cache_key] = resolution
            return resolution
        addresses: set[str] = set()
        collection = False
        errors: list[str] = []
        for full, entries in grouped.items():
            config = entries[0][2]
            explicit = [(index_expr, ref) for index_expr, ref, _config in entries if index_expr is not None]
            if explicit:
                seen: set[str] = set()
                for index_expr, ref in explicit:
                    if index_expr in seen:
                        continue
                    seen.add(index_expr)
                    key = self._eval_index(owner, config, index_expr)
                    if key is None:
                        errors.append(f"cannot resolve index [{index_expr}] in reference {ref}")
                        continue
                    instance = self.model.instances_by_base_key.get((full, key))
                    if instance is None:
                        errors.append(f"no plan instance found for reference {ref}")
                        continue
                    addresses.add(instance.address)
                if len(seen) > 1:
                    collection = True
            else:
                has_count = config.get("count_expression") is not None
                has_for_each = config.get("for_each_expression") is not None
                if has_count or has_for_each:
                    if has_count and "count.index" in refs and isinstance(owner.key, int):
                        instance = self.model.instances_by_base_key.get((full, owner.key))
                        if instance is None:
                            errors.append(f"no plan instance found for {full}[{owner.key}]")
                        else:
                            addresses.add(instance.address)
                    elif has_for_each and "each.key" in refs and isinstance(owner.key, str):
                        instance = self.model.instances_by_base_key.get((full, owner.key))
                        if instance is None:
                            errors.append(f"no plan instance found for {full}[{owner.key!r}]")
                        else:
                            addresses.add(instance.address)
                    elif "each.value" in refs:
                        errors.append(f"ambiguous each.value index for {full}")
                    else:
                        instances = self.model.instances_by_base.get(full, [])
                        if not instances:
                            errors.append(f"no plan instances found for {full}")
                        for instance in instances:
                            addresses.add(instance.address)
                        collection = True
                else:
                    instance = self.model.instances_by_base_key.get((full, None))
                    if instance is None:
                        errors.append(f"no plan instance found for {full}")
                    else:
                        addresses.add(instance.address)
        if errors:
            for message in errors:
                self.model.add("RELATION_UNRESOLVED", f"{owner.address}#{field_name}", message)
            resolution = Resolution(present=True, resolved=False, addresses=addresses, collection=collection)
        else:
            resolution = Resolution(present=True, resolved=True, addresses=addresses, collection=collection)
        self._field_cache[cache_key] = resolution
        return resolution

    def reference_targets(self, owner: Instance, ref: str) -> set[str] | None:
        parsed = self._parse_ref(owner, ref)
        if parsed is None:
            return None
        config, index_expr, _attr = parsed
        full = config["_full_address"]
        if index_expr is not None:
            key = self._eval_index(owner, config, index_expr)
            if key is None:
                return None
            instance = self.model.instances_by_base_key.get((full, key))
            return {instance.address} if instance is not None else set()
        has_count = config.get("count_expression") is not None
        has_for_each = config.get("for_each_expression") is not None
        if has_count or has_for_each:
            instances = self.model.instances_by_base.get(full, [])
            return {instance.address for instance in instances}
        instance = self.model.instances_by_base_key.get((full, None))
        return {instance.address} if instance is not None else set()

    def single(self, owner: Instance, field_name: str, required: bool = True) -> str | None:
        cache_key = (owner.address, field_name, required)
        if cache_key in self._single_cache:
            return self._single_cache[cache_key]
        resolution = self.field(owner, field_name)
        result: str | None = None
        if not resolution.present:
            if required:
                self.model.add(
                    "RELATION_UNRESOLVED",
                    f"{owner.address}#{field_name}",
                    "required relation field is not configured",
                )
        elif not resolution.resolved:
            result = None
        elif resolution.collection or len(resolution.addresses) != 1:
            self.model.add(
                "RELATION_UNRESOLVED",
                f"{owner.address}#{field_name}",
                f"relation is not unambiguous: {sorted(resolution.addresses)}",
            )
        else:
            result = next(iter(resolution.addresses))
        self._single_cache[cache_key] = result
        return result

    def collection(self, owner: Instance, field_name: str, required: bool = False) -> set[str] | None:
        cache_key = (owner.address, field_name, required)
        if cache_key in self._collection_cache:
            return self._collection_cache[cache_key]
        resolution = self.field(owner, field_name)
        result: set[str] | None = None
        if not resolution.present:
            if required:
                self.model.add(
                    "RELATION_UNRESOLVED",
                    f"{owner.address}#{field_name}",
                    "required collection relation field is not configured",
                )
            else:
                result = set()
        elif not resolution.resolved:
            result = None
        else:
            result = set(resolution.addresses)
        self._collection_cache[cache_key] = result
        return result

    def referenced_target_types(self, owner: Instance, field_name: str) -> set[str]:
        resolution = self.field(owner, field_name)
        types: set[str] = set()
        for address in resolution.addresses:
            target = self.model.instances.get(address)
            if target is not None:
                types.add(target.type)
        return types


def expand_condition_value(ctx: PlanContext, value: Any) -> Any:
    return ctx.expand(value)


def arn_components_match(actual: str, expected: str, ctx: PlanContext) -> bool:
    parsed_actual = parse_arn(actual)
    parsed_expected = parse_arn(expected)
    if parsed_actual is None or parsed_expected is None:
        return actual == expected
    for component in ("partition", "service", "region", "account"):
        actual_value = parsed_actual[component]
        expected_value = parsed_expected[component]
        if wildcard_in(expected_value) or wildcard_in(actual_value):
            return False
        if component == "partition":
            if expected_value != ctx.partition or actual_value != expected_value:
                return False
        elif component == "region":
            if expected_value == "":
                if actual_value != "":
                    return False
            elif expected_value != ctx.region or actual_value != expected_value:
                return False
        elif component == "account":
            if expected_value == "":
                if actual_value != "":
                    return False
            elif expected_value != ctx.account_id or actual_value != expected_value:
                return False
        else:
            if actual_value != expected_value:
                return False
    expected_resource = parsed_expected["resource"]
    actual_resource = parsed_actual["resource"]
    if actual_resource == expected_resource:
        return True
    # Only the Flow Logs trust policy generated identifier suffix is a wildcard pattern.
    if expected_resource == "vpc-flow-log/*":
        suffix = actual_resource[len("vpc-flow-log/"):] if actual_resource.startswith("vpc-flow-log/") else ""
        return bool(suffix)
    return False


def value_matches(actual: Any, expected: Any, ctx: PlanContext) -> bool:
    if isinstance(expected, list):
        if not isinstance(actual, list) or len(actual) != len(expected):
            return False
        return match_one_to_one(actual, expected, ctx)
    if isinstance(actual, list):
        return len(actual) == 1 and value_matches(actual[0], expected, ctx)
    if isinstance(expected, str) and isinstance(actual, str):
        if expected.startswith("arn:") or actual.startswith("arn:"):
            return arn_components_match(actual, expected, ctx)
        return actual == expected
    return actual == expected


def match_one_to_one(actual_values: list[Any], expected_values: list[Any], ctx: PlanContext) -> bool:
    if len(actual_values) != len(expected_values):
        return False
    used = [False] * len(expected_values)

    def assign(index: int) -> bool:
        if index == len(actual_values):
            return True
        for expected_index, expected in enumerate(expected_values):
            if used[expected_index]:
                continue
            if value_matches(actual_values[index], expected, ctx):
                used[expected_index] = True
                if assign(index + 1):
                    return True
                used[expected_index] = False
        return False

    return assign(0)


def condition_matches(expected: Any, actual: Any, ctx: PlanContext) -> bool:
    """Match exception conditions exactly against plan-derived values, independent of order."""
    if expected is None:
        return actual in (None, {})
    if not isinstance(expected, dict) or not isinstance(actual, dict):
        return False
    if set(expected.keys()) != set(actual.keys()):
        return False
    try:
        expanded = ctx.expand(expected)
    except ValueError:
        return False
    for operator, expected_values in expanded.items():
        actual_values = actual.get(operator)
        if not isinstance(expected_values, dict) or not isinstance(actual_values, dict):
            return False
        if set(expected_values.keys()) != set(actual_values.keys()):
            return False
        for key, expected_value in expected_values.items():
            actual_value = actual_values[key]
            if isinstance(expected_value, list):
                if not isinstance(actual_value, list) or len(actual_value) != len(expected_value):
                    return False
                if not match_one_to_one(actual_value, expected_value, ctx):
                    return False
            elif isinstance(actual_value, list):
                if len(actual_value) != 1 or not value_matches(actual_value[0], expected_value, ctx):
                    return False
            elif not value_matches(actual_value, expected_value, ctx):
                return False
    return True


def _single_string(value: Any) -> str | None:
    if isinstance(value, list):
        if len(value) != 1:
            return None
        value = value[0]
    return value if isinstance(value, str) else None


def _string_list(value: Any) -> list[str] | None:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return list(value)
    return None


def _principal_is_service(statement: dict[str, Any], service: str) -> bool:
    if "NotPrincipal" in statement:
        return False
    principal = statement.get("Principal")
    if not isinstance(principal, dict) or set(principal.keys()) != {"Service"}:
        return False
    return _single_string(principal.get("Service")) == service


def _conditions_exact(
    conditions: Any,
    string_equals_expected: dict[str, str],
    arn_like_expected: str,
) -> bool:
    if not isinstance(conditions, dict) or set(conditions.keys()) != {"StringEquals", "ArnLike"}:
        return False
    string_equals = conditions.get("StringEquals")
    arn_like = conditions.get("ArnLike")
    if not isinstance(string_equals, dict) or set(string_equals.keys()) != set(string_equals_expected):
        return False
    if not isinstance(arn_like, dict) or set(arn_like.keys()) != {"aws:SourceArn"}:
        return False
    for key, expected in string_equals_expected.items():
        if _single_string(string_equals.get(key)) != expected:
            return False
    return _single_string(arn_like.get("aws:SourceArn")) == arn_like_expected


def _trust_source_account_exact(statement: dict[str, Any], ctx: PlanContext) -> bool:
    conditions = statement.get("Condition")
    if not isinstance(conditions, dict):
        return False
    string_equals = conditions.get("StringEquals")
    if not isinstance(string_equals, dict):
        return False
    return _single_string(string_equals.get("aws:SourceAccount")) == ctx.account_id


def _statement_fields_exact(
    statement: dict[str, Any],
    allowed_keys: set[str],
    required_keys: set[str],
) -> bool:
    keys = set(statement.keys())
    return required_keys <= keys <= allowed_keys


def _flow_logs_trust_context(
    statement: dict[str, Any],
    resource_type: str,
    policy_kind: str,
    ctx: PlanContext,
) -> bool:
    if resource_type != "aws_iam_role" or policy_kind != "trust_policy":
        return False
    if not _statement_fields_exact(
        statement,
        {"Sid", "Effect", "Principal", "Action", "Condition"},
        {"Effect", "Principal", "Action", "Condition"},
    ):
        return False
    if statement.get("Effect") != "Allow":
        return False
    if not _principal_is_service(statement, "vpc-flow-logs.amazonaws.com"):
        return False
    if "Action" not in statement or "NotAction" in statement:
        return False
    if _string_list(statement.get("Action")) != ["sts:AssumeRole"]:
        return False
    return _conditions_exact(
        statement.get("Condition"),
        {"aws:SourceAccount": ctx.account_id},
        ctx.templates["flow_log_arn_scope"],
    )


def _ecs_trust_context(
    statement: dict[str, Any],
    resource_type: str,
    policy_kind: str,
    ctx: PlanContext,
) -> bool:
    if resource_type != "aws_iam_role" or policy_kind != "trust_policy":
        return False
    if not _statement_fields_exact(
        statement,
        {"Sid", "Effect", "Principal", "Action", "Condition"},
        {"Effect", "Principal", "Action", "Condition"},
    ):
        return False
    if statement.get("Effect") != "Allow":
        return False
    if not _principal_is_service(statement, "ecs-tasks.amazonaws.com"):
        return False
    if "Action" not in statement or "NotAction" in statement:
        return False
    if _string_list(statement.get("Action")) != ["sts:AssumeRole"]:
        return False
    return _conditions_exact(
        statement.get("Condition"),
        {"aws:SourceAccount": ctx.account_id},
        ctx.templates["ecs_source_arn_scope"],
    )


LOGS_DELIVERY_SERVICE = "delivery.logs.amazonaws.com"
LOGS_DELIVERY_KMS_ACTIONS = frozenset(
    {
        "kms:Encrypt",
        "kms:Decrypt",
        "kms:ReEncrypt*",
        "kms:ReEncryptFrom",
        "kms:ReEncryptTo",
        "kms:GenerateDataKey*",
        "kms:GenerateDataKey",
        "kms:GenerateDataKeyWithoutPlaintext",
        "kms:GenerateDataKeyPair",
        "kms:GenerateDataKeyPairWithoutPlaintext",
        "kms:DescribeKey",
    }
)
BUCKET_ACL_ACTIONS = frozenset({"s3:GetBucketAcl", "s3:ListBucket"})


def _key_policy_delivery_context(statement: dict[str, Any], ctx: PlanContext) -> bool:
    if not _statement_fields_exact(
        statement,
        {"Sid", "Effect", "Principal", "Action", "Resource", "Condition"},
        {"Effect", "Principal", "Action", "Resource", "Condition"},
    ):
        return False
    if statement.get("Effect") != "Allow":
        return False
    if not _principal_is_service(statement, LOGS_DELIVERY_SERVICE):
        return False
    if "Action" not in statement or "NotAction" in statement:
        return False
    actions = _string_list(statement.get("Action"))
    if not actions or any(action not in LOGS_DELIVERY_KMS_ACTIONS for action in actions):
        return False
    if "Resource" not in statement or "NotResource" in statement:
        return False
    if _string_list(statement.get("Resource")) != ["*"]:
        return False
    return _conditions_exact(
        statement.get("Condition"),
        {"aws:SourceAccount": ctx.account_id},
        ctx.templates["logs_service_arn"],
    )


def _bucket_policy_delivery_context(statement: dict[str, Any], ctx: PlanContext) -> bool:
    if not _statement_fields_exact(
        statement,
        {"Sid", "Effect", "Principal", "Action", "Resource", "Condition"},
        {"Effect", "Principal", "Action", "Resource", "Condition"},
    ):
        return False
    if statement.get("Effect") != "Allow":
        return False
    if not _principal_is_service(statement, LOGS_DELIVERY_SERVICE):
        return False
    if "Action" not in statement or "NotAction" in statement:
        return False
    actions = _string_list(statement.get("Action"))
    if not actions:
        return False
    if "Resource" not in statement or "NotResource" in statement:
        return False
    resources = _string_list(statement.get("Resource"))
    if resources is None:
        return False
    bucket_arn = ctx.templates["logs_bucket_arn"]
    if set(actions) <= BUCKET_ACL_ACTIONS:
        if resources != [bucket_arn]:
            return False
        return _conditions_exact(
            statement.get("Condition"),
            {"aws:SourceAccount": ctx.account_id},
            ctx.templates["logs_service_arn"],
        )
    if actions == ["s3:PutObject"]:
        expected_resource = f"{bucket_arn}/AWSLogs/{ctx.account_id}/*"
        if resources != [expected_resource]:
            return False
        return _conditions_exact(
            statement.get("Condition"),
            {
                "aws:SourceAccount": ctx.account_id,
                "s3:x-amz-acl": "bucket-owner-full-control",
            },
            ctx.templates["logs_service_arn"],
        )
    return False


def _guardduty_regions(ctx: PlanContext) -> list[str]:
    value = ctx.variables.get("guardduty_regions")
    if isinstance(value, list) and value and all(isinstance(item, str) and item for item in value):
        return list(value)
    return list(DEFAULT_GUARDDUTY_REGIONS)


def _guardduty_forward_rule_arns(ctx: PlanContext) -> list[str]:
    return [
        f"arn:{ctx.partition}:events:{region}:{ctx.account_id}:rule/{ctx.name_prefix}-guardduty-high-forward"
        for region in _guardduty_regions(ctx)
        if region != ctx.region
    ]


def _guardduty_forward_trust_context(
    statement: dict[str, Any], resource_type: str, policy_kind: str, ctx: PlanContext
) -> bool:
    if resource_type != "aws_iam_role" or policy_kind != "trust_policy":
        return False
    if not _statement_fields_exact(
        statement,
        {"Sid", "Effect", "Principal", "Action", "Condition"},
        {"Effect", "Principal", "Action", "Condition"},
    ):
        return False
    if statement.get("Effect") != "Allow":
        return False
    if not _principal_is_service(statement, "events.amazonaws.com"):
        return False
    if "Action" not in statement or "NotAction" in statement:
        return False
    if _string_list(statement.get("Action")) != ["sts:AssumeRole"]:
        return False
    conditions = statement.get("Condition")
    if not isinstance(conditions, dict) or set(conditions.keys()) != {"StringEquals", "ArnEquals"}:
        return False
    string_equals = conditions.get("StringEquals")
    arn_equals = conditions.get("ArnEquals")
    if not isinstance(string_equals, dict) or set(string_equals.keys()) != {"aws:SourceAccount"}:
        return False
    if _single_string(string_equals.get("aws:SourceAccount")) != ctx.account_id:
        return False
    if not isinstance(arn_equals, dict) or set(arn_equals.keys()) != {"aws:SourceArn"}:
        return False
    actual = _string_list(arn_equals.get("aws:SourceArn"))
    if actual is None or len(actual) != len(set(actual)):
        return False
    expected = _guardduty_forward_rule_arns(ctx)
    return set(actual) == set(expected) and len(actual) == len(expected)


def validate_condition_arns(
    address: str,
    resource_type: str,
    policy_kind: str,
    sid: str,
    statement: dict[str, Any],
    ctx: PlanContext,
    add,
) -> None:
    conditions = statement.get("Condition")
    if not isinstance(conditions, dict):
        return
    guardduty_forward = _guardduty_forward_trust_context(statement, resource_type, policy_kind, ctx)
    guardduty_forward_arns = set(_guardduty_forward_rule_arns(ctx))
    for operator, entries in conditions.items():
        if not isinstance(entries, dict):
            continue
        for key, raw_value in entries.items():
            for value in as_list(raw_value):
                if not isinstance(value, str) or not value.startswith("arn:"):
                    continue
                parsed = parse_arn(value)
                path = f"{address}#{sid}"
                if parsed is None:
                    add("ARN_CONDITION_MISMATCH", path, f"condition ARN is malformed: {value}")
                    continue
                mismatch = False
                if parsed["partition"] != ctx.partition or wildcard_in(parsed["partition"]):
                    mismatch = True
                if not parsed["service"] or wildcard_in(parsed["service"]):
                    mismatch = True
                if parsed["region"]:
                    if parsed["region"] != ctx.region:
                        if not (guardduty_forward and value in guardduty_forward_arns):
                            mismatch = True
                elif wildcard_in(parsed["region"]):
                    mismatch = True
                if parsed["service"] != "s3":
                    if parsed["account"] != ctx.account_id:
                        mismatch = True
                elif parsed["account"] != "":
                    mismatch = True
                if mismatch:
                    add(
                        "ARN_CONDITION_MISMATCH",
                        path,
                        f"condition ARN does not match plan partition/region/account values: {value}",
                    )
                    continue
                resource = parsed["resource"]
                if not wildcard_in(resource):
                    continue
                if value == ctx.templates["flow_log_arn_scope"]:
                    if not _flow_logs_trust_context(statement, resource_type, policy_kind, ctx):
                        add(
                            "FLOW_LOGS_TRUST_POLICY",
                            path,
                            "vpc-flow-log/* is only admitted in the official aws_iam_role trust statement "
                            "(Allow, vpc-flow-logs.amazonaws.com, sts:AssumeRole, exact SourceAccount and ArnLike SourceArn)",
                        )
                elif value == ctx.templates["ecs_source_arn_scope"]:
                    if not _ecs_trust_context(statement, resource_type, policy_kind, ctx):
                        add(
                            "ECS_TRUST_POLICY",
                            path,
                            "arn:aws:ecs:<region>:<account>:* is only admitted in the official ECS task "
                            "trust statement (Allow, ecs-tasks.amazonaws.com, sts:AssumeRole, exact "
                            "SourceAccount and ArnLike SourceArn)",
                        )
                elif value == ctx.templates["logs_service_arn"]:
                    valid = (
                        (policy_kind == "key_policy" and _key_policy_delivery_context(statement, ctx))
                        or (
                            policy_kind == "bucket_policy"
                            and resource_type == "aws_s3_bucket_policy"
                            and _bucket_policy_delivery_context(statement, ctx)
                        )
                    )
                    if not valid:
                        add(
                            "ARN_WILDCARD_NOT_ALLOWED",
                            path,
                            "arn:aws:logs:<region>:<account>:* is only admitted in the official "
                            "delivery.logs.amazonaws.com key-policy or bucket-policy statement",
                        )
                else:
                    add(
                        "ARN_WILDCARD_NOT_ALLOWED",
                        path,
                        f"ARN wildcard is not admitted in conditions: {value}",
                    )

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

    model = PlanModel(plan, add)
    resolver = Resolver(model)
    ctx = model.context
    resources = list(model.instances.values())

    # ---- Unknown security values -----------------------------------------------------------
    exceptions_by_address: dict[str, list[dict]] = {}
    for entry in gate_cfg.get("tolerated_unknowns") or []:
        exceptions_by_address.setdefault(str(entry.get("address")), []).append(entry)

    tolerated_keys: set[tuple[str, str]] = set()
    for res in resources:
        fields = SECURITY_FIELDS.get(res.type, [])
        if not fields:
            continue
        for path in flatten_unknown(res.after_unknown):
            field = top_field(path)
            if field not in fields:
                continue
            matched = None
            expressions = (res.config or {}).get("expressions") or {}
            for entry in exceptions_by_address.get(res.address, []):
                if field not in (entry.get("fields") or []):
                    continue
                ok = True
                required_refs = entry.get("allow_references")
                if required_refs is None and entry.get("allow_reference"):
                    required_refs = [entry["allow_reference"]]
                if required_refs:
                    if field in expressions:
                        refs = collect_references(expressions.get(field))
                    else:
                        refs = collect_references(expressions)
                    if not all(str(reference) in refs for reference in required_refs):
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
                    f"{res.address}#{path}",
                    f"security value is unknown at plan time without a documented tolerance: {path}",
                )
            else:
                tolerated_used.append(f"{res.address}#{field}")
                tolerated_keys.add((res.address, field))

    # ---- Wildcard / principal / AdministratorAccess on policy documents --------------------
    exceptions = list(gate_cfg.get("wildcard_exceptions") or [])
    for res in resources:
        serialized = json.dumps(res.after, sort_keys=True)
        if "AdministratorAccess" in serialized:
            add(
                "ADMINISTRATOR_ACCESS",
                res.address,
                "AdministratorAccess managed policy referenced or attached in the plan",
            )
        for attr, kind in POLICY_FIELDS.get(res.type, []):
            raw = res.after.get(attr)
            if not isinstance(raw, str):
                continue
            try:
                document = json.loads(raw)
            except Exception:  # noqa: BLE001
                add("POLICY_UNPARSEABLE", f"{res.address}#{attr}", f"{kind} is not valid JSON")
                continue
            statements = parse_statements(document)
            if statements is None:
                add(
                    "POLICY_UNPARSEABLE",
                    f"{res.address}#{attr}",
                    f"{kind} Statement must be an object or a non-empty list of objects",
                )
                continue
            for statement in statements:
                if not isinstance(statement, dict):
                    add(
                        "POLICY_UNPARSEABLE",
                        f"{res.address}#{attr}",
                        f"{kind} Statement contains a non-object element",
                    )
                    continue
                sid = str(statement.get("Sid") or "")
                effect = str(statement.get("Effect") or "")
                if (
                    ("Action" in statement and "NotAction" in statement)
                    or ("Resource" in statement and "NotResource" in statement)
                    or ("Principal" in statement and "NotPrincipal" in statement)
                ):
                    add(
                        "POLICY_UNPARSEABLE",
                        f"{res.address}#{sid}",
                        f"{kind} statement combines mutually exclusive elements "
                        "(Action/NotAction, Resource/NotResource or Principal/NotPrincipal)",
                    )
                    continue
                if "NotPrincipal" in statement:
                    if effect == "Allow":
                        add(
                            "POLICY_UNPARSEABLE",
                            f"{res.address}#{sid}",
                            f"{kind} Allow statement uses NotPrincipal, which AWS rejects",
                        )
                        continue
                    if kind != "bucket_policy":
                        add(
                            "NOT_PRINCIPAL_NOT_ALLOWED",
                            f"{res.address}#{sid}",
                            f"{kind} Deny NotPrincipal is not supported in this policy type",
                        )
                if "NotAction" in statement and effect != "Deny":
                    add(
                        "NOT_ACTION_NOT_ALLOWED",
                        f"{res.address}#{sid}",
                        f"{kind} Allow statement uses NotAction",
                    )
                if "NotResource" in statement and effect != "Deny":
                    add(
                        "NOT_RESOURCE_NOT_ALLOWED",
                        f"{res.address}#{sid}",
                        f"{kind} Allow statement uses NotResource",
                    )
                principal = statement.get("Principal")
                wildcard_principal = principal == "*" or (
                    isinstance(principal, dict)
                    and any("*" in as_list(value) for value in principal.values() if isinstance(value, (str, list)))
                )
                if wildcard_principal:
                    if kind == "key_policy":
                        add(
                            "KEY_POLICY_WILDCARD_PRINCIPAL",
                            f"{res.address}#{sid}",
                            'key policy statement uses Principal AWS "*"',
                        )
                    elif effect != "Deny":
                        add(
                            "WILDCARD_PRINCIPAL",
                            f"{res.address}#{sid}",
                            "Allow statement uses a wildcard principal",
                        )
                actions = [str(a) for a in as_list(statement.get("Action"))]
                resources_list = [str(r) for r in as_list(statement.get("Resource"))]
                conditions = statement.get("Condition") or None
                validate_condition_arns(res.address, res.type, kind, sid, statement, ctx, add)
                if (
                    kind == "trust_policy"
                    and res.type == "aws_iam_role"
                    and effect == "Allow"
                    and isinstance(principal, dict)
                    and "Service" in principal
                    and "NotPrincipal" not in statement
                    and [str(s) for s in as_list(principal.get("Service")) if str(s)]
                    and not _trust_source_account_exact(statement, ctx)
                ):
                    add(
                        "SERVICE_PRINCIPAL_TRUST_SOURCE_ACCOUNT",
                        f"{res.address}#{sid or 'nostatement'}",
                        "trust policy statement with a service Principal must require StringEquals "
                        "aws:SourceAccount equal to the plan account",
                    )
                if (
                    res.type == "aws_iam_role"
                    and kind == "trust_policy"
                    and isinstance(principal, dict)
                    and "Service" in principal
                    and "ecs-tasks.amazonaws.com" in [str(x) for x in as_list(principal.get("Service"))]
                    and ctx.templates["ecs_source_arn_scope"] not in json.dumps(statement)
                    and not _ecs_trust_context(statement, res.type, kind, ctx)
                ):
                    add(
                        "ECS_TRUST_POLICY",
                        f"{res.address}#{sid}",
                        "ECS task trust statement must be Allow, ecs-tasks.amazonaws.com, "
                        "sts:AssumeRole, StringEquals aws:SourceAccount and ArnLike aws:SourceArn "
                        "arn:aws:ecs:<region>:<account>:*",
                    )
                # In a KMS key policy, Resource "*" identifies the key the policy is
                # attached to (AWS KMS Developer Guide, Key policies). It is not a
                # wildcard there; IAM, S3 and trust policies still require an exact
                # exception for Resource "*".
                wildcard_resources = (
                    [r for r in resources_list if r != "*"] if kind == "key_policy" else resources_list
                )
                has_wildcard = any(wildcard_in(a) for a in actions) or any(
                    wildcard_in(r) for r in wildcard_resources
                )
                if not has_wildcard:
                    continue
                matched = None
                for exc in exceptions:
                    if str(exc.get("resource_type")) != res.type:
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
                    if not patterns or len(patterns) != len(resources_list):
                        continue
                    try:
                        expanded_patterns = [ctx.expand(pattern) for pattern in patterns]
                    except ValueError:
                        continue
                    if not match_one_to_one(resources_list, expanded_patterns, ctx):
                        continue
                    if not condition_matches(exc.get("conditions"), conditions, ctx):
                        continue
                    matched = exc
                    break
                if matched is None:
                    add(
                        "WILDCARD_NOT_ALLOWED",
                        f"{res.address}#{sid or 'nostatement'}",
                        f"wildcard in Action/Resource without an explicit exception "
                        f"(actions={actions}, resources={resources_list})",
                    )
                else:
                    exception_uses[str(matched.get("id"))] += 1
    for exc in exceptions:
        expected_uses = exc.get("expected_uses")
        if expected_uses is not None and exception_uses.get(str(exc.get("id")), 0) != int(expected_uses):
            add(
                "WILDCARD_EXCEPTION_MISMATCH",
                f"wildcard-exception#{exc.get('id')}",
                f"wildcard exception {exc.get('id')} expected {expected_uses} use(s) and was used "
                f"{exception_uses.get(str(exc.get('id')), 0)} time(s)",
            )

    # ---- Shared relation helpers -----------------------------------------------------------
    vpc_cache: dict[str, str | None] = {}

    def vpc_of(instance: Instance) -> str | None:
        if instance.address not in vpc_cache:
            vpc_cache[instance.address] = resolver.single(instance, "vpc_id", required=True)
        return vpc_cache[instance.address]

    def tier_of(instance: Instance) -> str | None:
        tier = (instance.after.get("tags") or {}).get("Tier")
        return str(tier) if tier is not None else None

    # ---- Security groups (including the VPC default security group) ------------------------
    def iter_key_values(obj: Any, key: str) -> list[Any]:
        found: list[Any] = []
        if isinstance(obj, dict):
            for item_key, value in obj.items():
                if item_key == key:
                    found.append(value)
                found.extend(iter_key_values(value, key))
        elif isinstance(obj, list):
            for item in obj:
                found.extend(iter_key_values(item, key))
        return found

    def rule_cidrs(instance: Instance) -> list[str]:
        cidrs: list[str] = []
        for attr in ("cidr_blocks", "ipv6_cidr_blocks", "cidr_ipv4", "cidr_ipv6"):
            for value in as_list(instance.after.get(attr)):
                if isinstance(value, str) and value:
                    cidrs.append(value)
        return cidrs

    def endpoint_is_approved_gateway(instance: Instance | None) -> bool:
        if instance is None or instance.type != "aws_vpc_endpoint":
            return False
        if str(instance.after.get("vpc_endpoint_type") or "").lower() != "gateway":
            return False
        service = str(instance.after.get("service_name") or "")
        return service.rsplit(".", 1)[-1] in APPROVED_GATEWAY_SERVICES

    def resolve_refs(owner: Instance, refs: set[str]) -> tuple[set[str], bool]:
        targets: set[str] = set()
        unresolved = False
        for ref in sorted(refs):
            result = resolver.reference_targets(owner, ref)
            if result is None:
                unresolved = True
            else:
                targets.update(result)
        return targets, unresolved

    def all_security_groups(targets: set[str]) -> bool:
        return bool(targets) and all(
            (model.instances.get(address) is not None and model.instances[address].type == "aws_security_group")
            for address in targets
        )

    def all_approved_gateways(targets: set[str]) -> bool:
        return bool(targets) and all(endpoint_is_approved_gateway(model.instances.get(address)) for address in targets)

    alb_sg_addresses: set[str] = set()
    for load_balancer in model.by_type("aws_lb"):
        lb_sgs = resolver.collection(load_balancer, "security_groups", required=False)
        if lb_sgs:
            alb_sg_addresses.update(lb_sgs)

    cloudfront_prefix_list_id = str(ctx.variables.get("cloudfront_prefix_list_id") or "")

    def expression_uses_cloudfront_prefix_list(expression: Any) -> bool:
        refs = collect_references(expression)
        return any(
            ref == "var.cloudfront_prefix_list_id" or ref.startswith("var.cloudfront_prefix_list_id.")
            for ref in refs
        )

    def uses_cloudfront_prefix_list(values: list[Any], expression: Any = None) -> bool:
        if cloudfront_prefix_list_id and any(str(value) == cloudfront_prefix_list_id for value in values):
            return True
        return expression_uses_cloudfront_prefix_list(expression)

    def cloudfront_prefix_list_allowed(
        owner_sg: str | None,
        direction: str,
        from_port: Any,
        to_port: Any,
        protocol: Any,
    ) -> bool:
        return (
            owner_sg in alb_sg_addresses
            and direction == "ingress"
            and str(from_port) == "443"
            and str(to_port) == "443"
            and str(protocol).lower() == "tcp"
        )

    for res in resources:
        rtype = res.type
        if rtype in ("aws_security_group", "aws_default_security_group"):
            expressions = (res.config or {}).get("expressions") or {}
            for direction in ("ingress", "egress"):
                rules = res.after.get(direction) or []
                if not isinstance(rules, list):
                    continue
                direction_expression = expressions.get(direction)
                for rule in rules:
                    if not isinstance(rule, dict):
                        continue
                    cidrs = [str(c) for c in as_list(rule.get("cidr_blocks")) if c] + [
                        str(c) for c in as_list(rule.get("ipv6_cidr_blocks")) if c
                    ]
                    open_cidrs = [cidr for cidr in cidrs if cidr in OPEN_CIDRS]
                    if open_cidrs:
                        add(
                            "SG_OPEN_WORLD",
                            f"{res.address}#{direction}",
                            f"security group rule admits world ingress/egress: {open_cidrs}",
                        )
                    for cidr in cidrs:
                        if cidr not in OPEN_CIDRS:
                            add(
                                "SG_RULE_CIDR_NOT_ALLOWED",
                                f"{res.address}#{direction}",
                                f"security group rules may only target security groups or approved gateway "
                                f"endpoint prefix lists, never CIDRs: {cidr}",
                            )
                    sg_values = [str(value) for value in as_list(rule.get("security_groups")) if value]
                    sg_refs: set[str] = set()
                    for value in iter_key_values(direction_expression, "security_groups"):
                        sg_refs.update(collect_references(value))
                    if sg_values or sg_refs:
                        targets, unresolved = resolve_refs(res, sg_refs)
                        if not targets or unresolved or not all_security_groups(targets):
                            add(
                                "SG_RULE_TARGET_NOT_APPROVED",
                                f"{res.address}#{direction}",
                                "inline security group rule security_groups must reference only plan security groups",
                            )
                    prefix_values = [str(value) for value in as_list(rule.get("prefix_list_ids")) if value]
                    prefix_expressions = list(iter_key_values(direction_expression, "prefix_list_ids"))
                    prefix_refs: set[str] = set()
                    for value in prefix_expressions:
                        prefix_refs.update(collect_references(value))
                    if prefix_values or prefix_refs:
                        if uses_cloudfront_prefix_list(prefix_values, prefix_expressions):
                            if not cloudfront_prefix_list_allowed(
                                res.address,
                                direction,
                                rule.get("from_port"),
                                rule.get("to_port"),
                                rule.get("protocol"),
                            ):
                                add(
                                    "CLOUDFRONT_PREFIX_LIST_NOT_ALLOWED",
                                    f"{res.address}#{direction}",
                                    "the CloudFront prefix list is only allowed as TCP/443 ingress on the ALB "
                                    "security group",
                                )
                        else:
                            targets, unresolved = resolve_refs(res, prefix_refs)
                            if not targets or unresolved or not all_approved_gateways(targets):
                                add(
                                    "SG_RULE_PREFIX_LIST_NOT_APPROVED",
                                    f"{res.address}#{direction}",
                                    "inline security group rule prefix_list_ids must reference an approved gateway "
                                    "endpoint (s3 or dynamodb)",
                                )
            if rtype == "aws_default_security_group":
                configured = expressions
                has_rules = bool(res.after.get("ingress")) or bool(res.after.get("egress"))
                if has_rules or "ingress" in configured or "egress" in configured:
                    add(
                        "DEFAULT_SG_HAS_RULES",
                        res.address,
                        "VPC default security group must not declare ingress or egress rules",
                    )

    for res in (
        model.by_type("aws_security_group_rule")
        + model.by_type("aws_vpc_security_group_ingress_rule")
        + model.by_type("aws_vpc_security_group_egress_rule")
    ):
        cidrs = rule_cidrs(res)
        open_cidrs = [cidr for cidr in cidrs if cidr in OPEN_CIDRS]
        if open_cidrs:
            add("SG_OPEN_WORLD", res.address, f"security group rule admits world traffic: {open_cidrs}")
        for cidr in cidrs:
            if cidr not in OPEN_CIDRS:
                add(
                    "SG_RULE_CIDR_NOT_ALLOWED",
                    res.address,
                    f"security group rules may only target security groups or approved gateway endpoint "
                    f"prefix lists, never CIDRs: {cidr}",
                )
        expressions = (res.config or {}).get("expressions") or {}
        if res.type == "aws_security_group_rule":
            if res.after.get("self") is not True:
                if "source_security_group_id" in expressions or res.after.get("source_security_group_id"):
                    refs = collect_references(expressions.get("source_security_group_id"))
                    targets, unresolved = resolve_refs(res, refs)
                    if not refs or unresolved or not all_security_groups(targets):
                        add(
                            "SG_RULE_TARGET_NOT_APPROVED",
                            res.address,
                            "source_security_group_id must reference a plan security group",
                        )
            prefix_values = [str(value) for value in as_list(res.after.get("prefix_list_ids")) if value]
            prefix_expr = expressions.get("prefix_list_ids")
            prefix_refs = collect_references(prefix_expr)
            if prefix_values or prefix_refs or "prefix_list_ids" in expressions:
                if uses_cloudfront_prefix_list(prefix_values, prefix_expr):
                    owner_sg = resolver.single(res, "security_group_id", required=False)
                    if not cloudfront_prefix_list_allowed(
                        owner_sg,
                        str(res.after.get("type") or ""),
                        res.after.get("from_port"),
                        res.after.get("to_port"),
                        res.after.get("protocol"),
                    ):
                        add(
                            "CLOUDFRONT_PREFIX_LIST_NOT_ALLOWED",
                            res.address,
                            "the CloudFront prefix list is only allowed as TCP/443 ingress on the ALB "
                            "security group",
                        )
                else:
                    targets, unresolved = resolve_refs(res, prefix_refs)
                    if not prefix_refs or unresolved or not all_approved_gateways(targets):
                        add(
                            "SG_RULE_PREFIX_LIST_NOT_APPROVED",
                            res.address,
                            "prefix_list_ids must reference the prefix list of an approved gateway endpoint "
                            "(s3 or dynamodb)",
                        )
        else:
            if "referenced_security_group_id" in expressions or res.after.get("referenced_security_group_id"):
                if "referenced_security_group_id" in expressions:
                    target_addr = resolver.single(res, "referenced_security_group_id", required=False)
                    target = model.instances.get(target_addr) if target_addr is not None else None
                    if target is None or target.type != "aws_security_group":
                        add(
                            "SG_RULE_TARGET_NOT_APPROVED",
                            res.address,
                            f"referenced_security_group_id must reference a security group, got {target_addr}",
                        )
                else:
                    add(
                        "SG_RULE_TARGET_NOT_APPROVED",
                        res.address,
                        "referenced_security_group_id must reference a plan security group, not a literal",
                    )
            prefix_value = res.after.get("prefix_list_id")
            prefix_values = [str(prefix_value)] if isinstance(prefix_value, str) and prefix_value else []
            prefix_expr = expressions.get("prefix_list_id")
            if prefix_values or "prefix_list_id" in expressions:
                if uses_cloudfront_prefix_list(prefix_values, prefix_expr):
                    owner_sg = resolver.single(res, "security_group_id", required=False)
                    direction = "ingress" if res.type.endswith("ingress_rule") else "egress"
                    if not cloudfront_prefix_list_allowed(
                        owner_sg,
                        direction,
                        res.after.get("from_port"),
                        res.after.get("to_port"),
                        res.after.get("ip_protocol"),
                    ):
                        add(
                            "CLOUDFRONT_PREFIX_LIST_NOT_ALLOWED",
                            res.address,
                            "the CloudFront prefix list is only allowed as TCP/443 ingress on the ALB "
                            "security group",
                        )
                elif "prefix_list_id" in expressions:
                    target_addr = resolver.single(res, "prefix_list_id", required=False)
                    target = model.instances.get(target_addr) if target_addr is not None else None
                    if not endpoint_is_approved_gateway(target):
                        add(
                            "SG_RULE_PREFIX_LIST_NOT_APPROVED",
                            res.address,
                            "prefix_list_id must reference the prefix list of an approved gateway endpoint "
                            f"(s3 or dynamodb), got {target_addr}",
                        )
                else:
                    add(
                        "SG_RULE_PREFIX_LIST_NOT_APPROVED",
                        res.address,
                        "prefix_list_id must reference an approved gateway endpoint prefix list, not a literal",
                    )

    nat_gateways = model.by_type("aws_nat_gateway")
    for nat in nat_gateways:
        add(
            "NAT_NOT_ALLOWED",
            nat.address,
            "NAT gateways are prohibited: private VPC endpoints replace NAT in this architecture",
        )

    vpcs = model.by_type("aws_vpc")
    default_sgs = model.by_type("aws_default_security_group")
    linked_default_sgs: dict[str, list[str]] = {vpc.address: [] for vpc in vpcs}
    if not vpcs:
        add("DEFAULT_SG_MISSING", "aws_vpc", "no aws_vpc in plan to own a default security group")
    for sg in default_sgs:
        vpc_addr = resolver.single(sg, "vpc_id", required=True)
        if vpc_addr is None:
            continue
        if vpc_addr not in linked_default_sgs:
            add("DEFAULT_SG_MISSING", sg.address, f"default security group is not linked to a plan VPC: {vpc_addr}")
            continue
        linked_default_sgs[vpc_addr].append(sg.address)
    for vpc in vpcs:
        owners = linked_default_sgs[vpc.address]
        if len(owners) == 0:
            add("DEFAULT_SG_MISSING", vpc.address, "VPC has no aws_default_security_group")
        elif len(owners) > 1:
            add(
                "DEFAULT_SG_DUPLICATE",
                vpc.address,
                f"VPC has {len(owners)} aws_default_security_group resources; expected exactly one",
            )

    # ---- Network tiers, route table associations, routes and data NACL ---------------------
    subnets = model.by_type("aws_subnet")
    tiers: dict[str, set[str]] = {tier: set() for tier in SUBNET_TIERS}
    data_subnets_by_vpc: dict[str, set[str]] = defaultdict(set)
    for subnet in subnets:
        tier = tier_of(subnet)
        if tier in tiers:
            tiers[tier].add(str(subnet.after.get("availability_zone_id")))
        vpc_addr = vpc_of(subnet)
        if tier == "data" and vpc_addr is not None:
            data_subnets_by_vpc[vpc_addr].add(subnet.address)
    for tier, zones in tiers.items():
        if len(zones) < 2:
            add(
                "SUBNET_TIER_COVERAGE",
                f"aws_subnet#{tier}",
                f"tier {tier} must span at least two Availability Zone IDs",
            )

    associations = model.by_type("aws_route_table_association")
    associations_by_subnet: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for association in associations:
        subnet_addr = resolver.single(association, "subnet_id", required=True)
        table_addr = resolver.single(association, "route_table_id", required=True)
        if subnet_addr is None or table_addr is None:
            continue
        subnet = model.instances.get(subnet_addr)
        table = model.instances.get(table_addr)
        if subnet is None or table is None or subnet.type != "aws_subnet" or table.type != "aws_route_table":
            add(
                "ROUTE_TABLE_ASSOCIATION_MISMATCH",
                association.address,
                f"association must link aws_subnet to aws_route_table, got {subnet_addr} -> {table_addr}",
            )
            continue
        associations_by_subnet[subnet_addr].append((association.address, table_addr))
    for subnet_addr, pairs in associations_by_subnet.items():
        if len(pairs) > 1:
            add(
                "ROUTE_TABLE_ASSOCIATION_DUPLICATE",
                subnet_addr,
                f"subnet has {len(pairs)} explicit route table associations: {[assoc for assoc, _ in pairs]}",
            )
    for subnet in subnets:
        tier = tier_of(subnet)
        if tier not in ("app", "data"):
            continue
        pairs = associations_by_subnet.get(subnet.address, [])
        if not pairs:
            add(
                "ROUTE_TABLE_ASSOCIATION_MISSING",
                subnet.address,
                f"{tier} subnet has no explicit aws_route_table_association",
            )
            continue
        subnet_vpc = vpc_of(subnet)
        for association_addr, table_addr in pairs:
            table = model.instances.get(table_addr)
            if table is None:
                continue
            table_tier = tier_of(table)
            if table_tier != tier:
                add(
                    "ROUTE_TABLE_ASSOCIATION_MISMATCH",
                    association_addr,
                    f"association targets {table_tier} route table for {tier} subnet",
                )
            table_vpc = vpc_of(table)
            if subnet_vpc is not None and table_vpc is not None and subnet_vpc != table_vpc:
                add(
                    "ROUTE_TABLE_ASSOCIATION_MISMATCH",
                    association_addr,
                    f"association crosses VPCs: subnet in {subnet_vpc}, table in {table_vpc}",
                )

    route_tables = model.by_type("aws_route_table")
    for table in route_tables:
        tier = tier_of(table)
        expressions = (table.config or {}).get("expressions") or {}
        if "route" in expressions:
            if tier in ("app", "data"):
                add(
                    "ROUTE_IN_PRIVATE_TABLE",
                    table.address,
                    "aws_route_table declares inline route blocks in a private tier table",
                )
            route_refs = collect_references(expressions.get("route"))
            if any("aws_internet_gateway" in ref for ref in route_refs) and tier != "public":
                add(
                    "IGW_ROUTE_NOT_PUBLIC",
                    table.address,
                    "inline route block targets an internet gateway outside a public route table",
                )
        after_routes = table.after.get("route")
        if isinstance(after_routes, list) and after_routes and tier in ("app", "data"):
            add(
                "ROUTE_IN_PRIVATE_TABLE",
                table.address,
                "aws_route_table has explicit routes in a private tier table",
            )

    for route in model.by_type("aws_route"):
        table_addr = resolver.single(route, "route_table_id", required=True)
        if table_addr is None:
            continue
        table = model.instances.get(table_addr)
        if table is None or table.type != "aws_route_table":
            add(
                "ROUTE_IN_PRIVATE_TABLE",
                route.address,
                f"route target is not a plan aws_route_table: {table_addr}",
            )
            continue
        tier = tier_of(table)
        if tier in ("app", "data"):
            add(
                "ROUTE_IN_PRIVATE_TABLE",
                route.address,
                f"explicit aws_route targets {tier} route table {table_addr}",
            )
        igw = "aws_internet_gateway" in resolver.referenced_target_types(route, "gateway_id")
        if not igw and isinstance(route.after.get("gateway_id"), str) and route.after.get("gateway_id"):
            igw = True
        if igw and tier != "public":
            add(
                "IGW_ROUTE_NOT_PUBLIC",
                route.address,
                f"internet gateway route targets non-public route table {table_addr}",
            )

    for endpoint in model.by_type("aws_vpc_endpoint"):
        if str(endpoint.after.get("vpc_endpoint_type") or "").lower() != "gateway":
            continue
        tables = resolver.collection(endpoint, "route_table_ids", required=False) or set()
        if not tables:
            add(
                "GATEWAY_ENDPOINT_ROUTE_TABLE_NOT_APP",
                endpoint.address,
                "gateway endpoint must be associated only with app route tables",
            )
        for table_addr in tables:
            table = model.instances.get(table_addr)
            if table is None or table.type != "aws_route_table" or tier_of(table) != "app":
                add(
                    "GATEWAY_ENDPOINT_ROUTE_TABLE_NOT_APP",
                    endpoint.address,
                    f"gateway endpoint route table must be an app route table, got {table_addr}",
                )

    nacls = model.by_type("aws_network_acl")
    nacl_assoc_subnets: dict[str, set[str]] = {nacl.address: set() for nacl in nacls}
    nacl_vpc: dict[str, str | None] = {}
    for nacl in nacls:
        nacl_vpc[nacl.address] = vpc_of(nacl)
        subnets_for_nacl = resolver.collection(nacl, "subnet_ids", required=False)
        if subnets_for_nacl:
            for subnet_addr in subnets_for_nacl:
                subnet = model.instances.get(subnet_addr)
                if subnet is None or subnet.type != "aws_subnet":
                    add(
                        "NACL_DATA_WRONG_ASSOCIATION",
                        nacl.address,
                        f"network ACL subnet_ids entry is not a plan subnet: {subnet_addr}",
                    )
                    continue
                nacl_assoc_subnets[nacl.address].add(subnet_addr)
    subnet_to_nacls: dict[str, set[str]] = defaultdict(set)
    for nacl_addr, subnet_addrs in nacl_assoc_subnets.items():
        for subnet_addr in subnet_addrs:
            subnet_to_nacls[subnet_addr].add(nacl_addr)
    for acl_assoc in model.by_type("aws_network_acl_association"):
        nacl_addr = resolver.single(acl_assoc, "network_acl_id", required=True)
        subnet_addr = resolver.single(acl_assoc, "subnet_id", required=True)
        if nacl_addr is None or subnet_addr is None:
            continue
        nacl = model.instances.get(nacl_addr)
        subnet = model.instances.get(subnet_addr)
        if nacl is None or subnet is None or nacl.type != "aws_network_acl" or subnet.type != "aws_subnet":
            add(
                "NACL_DATA_WRONG_ASSOCIATION",
                acl_assoc.address,
                f"network ACL association must link aws_network_acl to aws_subnet: {nacl_addr} -> {subnet_addr}",
            )
            continue
        nacl_assoc_subnets.setdefault(nacl_addr, set()).add(subnet_addr)
        subnet_to_nacls[subnet_addr].add(nacl_addr)

    nacl_rules_by_nacl: dict[str, list[Instance]] = defaultdict(list)
    for acl_rule in model.by_type("aws_network_acl_rule"):
        nacl_addr = resolver.single(acl_rule, "network_acl_id", required=True)
        if nacl_addr is not None:
            nacl_rules_by_nacl[nacl_addr].append(acl_rule)

    for vpc_addr, data_subnets in data_subnets_by_vpc.items():
        if not data_subnets:
            continue
        candidate_nacls = [nacl for nacl in nacls if nacl_vpc.get(nacl.address) == vpc_addr]
        tagged = [nacl for nacl in candidate_nacls if tier_of(nacl) == "data"]
        primary: Instance | None = None
        if len(tagged) == 1:
            primary = tagged[0]
        elif len(tagged) > 1:
            for nacl in tagged:
                add(
                    "NACL_DATA_WRONG_ASSOCIATION",
                    nacl.address,
                    "multiple network ACLs are tagged as the data tier ACL",
                )
            primary = tagged[0]
        else:
            full_matches = [nacl for nacl in candidate_nacls if nacl_assoc_subnets.get(nacl.address, set()) == data_subnets]
            if len(full_matches) == 1:
                primary = full_matches[0]
            elif len(full_matches) > 1:
                for nacl in full_matches:
                    add(
                        "NACL_DATA_WRONG_ASSOCIATION",
                        nacl.address,
                        "multiple network ACLs are associated with exactly the data subnets",
                    )
                primary = full_matches[0]
            else:
                add("NACL_DATA_MISSING", vpc_addr, "VPC has no data tier network ACL")
        if primary is None:
            continue
        associated = nacl_assoc_subnets.get(primary.address, set())
        if associated != data_subnets:
            add(
                "NACL_DATA_ASSOCIATION_MISMATCH",
                primary.address,
                f"data NACL must be associated exactly with data subnets of {vpc_addr}: "
                f"expected {sorted(data_subnets)}, got {sorted(associated)}",
            )
        configured = (primary.config or {}).get("expressions") or {}
        if (
            primary.after.get("ingress")
            or primary.after.get("egress")
            or "ingress" in configured
            or "egress" in configured
            or nacl_rules_by_nacl.get(primary.address)
        ):
            add(
                "NACL_DATA_HAS_RULES",
                primary.address,
                "data tier NACL must deny all traffic (no ingress or egress rules)",
            )
        for subnet_addr in data_subnets:
            for nacl_addr in subnet_to_nacls.get(subnet_addr, set()):
                if nacl_addr != primary.address:
                    add(
                        "NACL_DATA_WRONG_ASSOCIATION",
                        f"{subnet_addr}#{nacl_addr}",
                        f"data subnet is associated with non-data NACL {nacl_addr}",
                    )

    # ---- Security group inline/separate rule conflict --------------------------------------
    sg_rule_owners: dict[str, list[str]] = defaultdict(list)
    for rtype in ("aws_security_group_rule", "aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_egress_rule"):
        for rule in model.by_type(rtype):
            sg_addr = resolver.single(rule, "security_group_id", required=False)
            if sg_addr is not None:
                sg_rule_owners[sg_addr].append(rule.address)
    for sg_addr in sorted(sg_rule_owners):
        sg = model.instances.get(sg_addr)
        if sg is None or sg.type != "aws_security_group":
            continue
        expressions = (sg.config or {}).get("expressions") or {}
        inline_configured = "ingress" in expressions or "egress" in expressions
        inline_present = bool(sg.after.get("ingress")) or bool(sg.after.get("egress"))
        if inline_configured or inline_present:
            add(
                "SG_INLINE_WITH_SEPARATE_RULES",
                sg.address,
                "aws_security_group is the security_group_id of separate rule resources and must not "
                "configure inline ingress or egress, even empty: "
                + ", ".join(sorted(sg_rule_owners[sg_addr])),
            )

    # ---- RDS security groups must have no rules -------------------------------------------
    rds_sg_addresses: set[str] = set()
    for db in model.by_type("aws_db_instance"):
        for sg_addr in resolver.collection(db, "vpc_security_group_ids", required=False) or set():
            rds_sg_addresses.add(sg_addr)
    for sg_addr in sorted(rds_sg_addresses):
        sg = model.instances.get(sg_addr)
        if sg is None:
            continue
        if sg.after.get("ingress") or sg.after.get("egress") or sg_rule_owners.get(sg_addr):
            add(
                "RDS_SG_HAS_RULES",
                sg_addr,
                "RDS security group must have no ingress and no egress rules",
            )

    # ---- Baseline control checks ------------------------------------------------------------
    password_policies = model.by_type("aws_iam_account_password_policy")
    if not password_policies:
        add("PASSWORD_POLICY_WEAK", "aws_iam_account_password_policy", "IAM password policy is missing")
    for policy in password_policies:
        if not (
            policy.after.get("minimum_password_length") == 14
            and policy.after.get("max_password_age") == 90
            and policy.after.get("password_reuse_prevention") == 24
        ):
            add("PASSWORD_POLICY_WEAK", policy.address, "IAM password policy must be 14/90/24")

    account_pabs = model.by_type("aws_s3_account_public_access_block")
    if not account_pabs:
        add(
            "PUBLIC_ACCESS_BLOCK_INCOMPLETE",
            "aws_s3_account_public_access_block",
            "account public access block missing",
        )
    for block in account_pabs:
        if not all(block.after.get(flag) is True for flag in BPA_FLAGS):
            add(
                "PUBLIC_ACCESS_BLOCK_INCOMPLETE",
                block.address,
                "account public access block must set all four flags true",
            )

    keys = model.by_type("aws_kms_key")
    if not keys:
        add("KMS_ROTATION_DISABLED", "aws_kms_key", "no KMS key in plan")
    for key in keys:
        if key.after.get("enable_key_rotation") is not True:
            add("KMS_ROTATION_DISABLED", key.address, "KMS key must enable annual rotation")

    def related_instances(candidates: list[Instance], field_name: str, target_address: str) -> list[Instance]:
        related: list[Instance] = []
        for candidate in candidates:
            target = resolver.single(candidate, field_name, required=True)
            if target == target_address:
                related.append(candidate)
        return related

    def policy_denies_insecure_transport(policy_raw: Any) -> bool:
        if not isinstance(policy_raw, str):
            return False
        try:
            document = json.loads(policy_raw)
        except Exception:  # noqa: BLE001
            return False
        statements = parse_statements(document) or []
        for statement in statements:
            if not isinstance(statement, dict) or statement.get("Effect") != "Deny":
                continue
            conditions = statement.get("Condition") or {}
            bool_conditions = conditions.get("Bool") if isinstance(conditions, dict) else None
            if not isinstance(bool_conditions, dict):
                continue
            value = bool_conditions.get("aws:SecureTransport")
            if value is False or str(value).lower() == "false":
                return True
        return False

    buckets = model.by_type("aws_s3_bucket")
    if not buckets:
        add("S3_BUCKET_MISSING", "aws_s3_bucket", "no aws_s3_bucket in plan")
    versionings = model.by_type("aws_s3_bucket_versioning")
    sse_configs = model.by_type("aws_s3_bucket_server_side_encryption_configuration")
    bucket_pabs = model.by_type("aws_s3_bucket_public_access_block")
    lifecycles = model.by_type("aws_s3_bucket_lifecycle_configuration")
    object_locks = model.by_type("aws_s3_bucket_object_lock_configuration")
    bucket_policies = model.by_type("aws_s3_bucket_policy")

    for bucket in buckets:
        bucket_address = bucket.address
        versioning_rel = related_instances(versionings, "bucket", bucket_address)
        versioning_ok = False
        if len(versioning_rel) == 1:
            configuration = as_list(versioning_rel[0].after.get("versioning_configuration"))
            if any(isinstance(item, dict) and item.get("status") == "Enabled" for item in configuration):
                versioning_ok = True
        if not versioning_ok:
            add(
                "S3_VERSIONING_MISSING",
                bucket_address,
                "bucket must have exactly one versioning configuration Enabled related by reference",
            )

        sse_rel = related_instances(sse_configs, "bucket", bucket_address)
        sse_ok = False
        if len(sse_rel) == 1:
            sse_instance = sse_rel[0]
            cmk_reference = False
            for target_address in resolver.field(sse_instance, "rule").addresses:
                target = model.instances.get(target_address)
                if target is not None and target.type == "aws_kms_key":
                    cmk_reference = True
            for rule in as_list(sse_instance.after.get("rule")):
                if not isinstance(rule, dict):
                    continue
                applies = as_list(rule.get("apply_server_side_encryption_by_default"))
                algorithm_ok = any(
                    isinstance(item, dict) and item.get("sse_algorithm") == "aws:kms" for item in applies
                )
                kms_value_ok = any(
                    isinstance(item, dict) and bool(item.get("kms_master_key_id")) for item in applies
                )
                if algorithm_ok and (cmk_reference or kms_value_ok) and rule.get("bucket_key_enabled") is False:
                    sse_ok = True
        if not sse_ok:
            add(
                "S3_SSE_MISSING",
                bucket_address,
                "bucket requires SSE-KMS with a CMK and bucket keys disabled related by reference",
            )

        pab_rel = related_instances(bucket_pabs, "bucket", bucket_address)
        if len(pab_rel) != 1 or not all(pab_rel[0].after.get(flag) is True for flag in BPA_FLAGS):
            add(
                "PUBLIC_ACCESS_BLOCK_INCOMPLETE",
                bucket_address,
                "bucket must have its own public access block with all four flags true",
            )

        lifecycle_rel = related_instances(lifecycles, "bucket", bucket_address)
        lifecycle_ok = False
        if len(lifecycle_rel) == 1:
            for rule in as_list(lifecycle_rel[0].after.get("rule")):
                if not isinstance(rule, dict) or rule.get("status") != "Enabled":
                    continue
                for transition in as_list(rule.get("transition")):
                    if (
                        isinstance(transition, dict)
                        and transition.get("days") == 180
                        and transition.get("storage_class") == "GLACIER"
                    ):
                        lifecycle_ok = True
        if not lifecycle_ok:
            add(
                "S3_LIFECYCLE_MISSING",
                bucket_address,
                "bucket requires an Enabled lifecycle transition to GLACIER at 180 days related by reference",
            )

        policy_rel = related_instances(bucket_policies, "bucket", bucket_address)
        tls_ok = len(policy_rel) == 1 and policy_denies_insecure_transport(policy_rel[0].after.get("policy"))
        if not tls_ok:
            add(
                "S3_TLS_DENY_MISSING",
                bucket_address,
                "bucket policy must deny requests without TLS and be related by reference to the bucket",
            )

        object_lock_rel = related_instances(object_locks, "bucket", bucket_address)
        object_lock_ok = False
        if len(object_lock_rel) == 1 and bucket.after.get("object_lock_enabled") is True:
            for rule in as_list(object_lock_rel[0].after.get("rule")):
                if not isinstance(rule, dict):
                    continue
                for retention in as_list(rule.get("default_retention")):
                    if (
                        isinstance(retention, dict)
                        and retention.get("mode") == "COMPLIANCE"
                        and int(retention.get("days") or 0) >= 1
                    ):
                        object_lock_ok = True
        if not object_lock_ok:
            add(
                "S3_OBJECT_LOCK_MISSING",
                bucket_address,
                "bucket requires Object Lock with COMPLIANCE default retention related by reference",
            )

    def has_cloudtrail_describe_statement(policy_raw: Any) -> bool:
        if not isinstance(policy_raw, str):
            return False
        try:
            document = json.loads(policy_raw)
        except Exception:  # noqa: BLE001
            return False
        statements = parse_statements(document) or []
        for statement in statements:
            if not isinstance(statement, dict) or statement.get("Effect") != "Allow":
                continue
            principal = statement.get("Principal")
            if not isinstance(principal, dict) or principal.get("Service") != "cloudtrail.amazonaws.com":
                continue
            actions = [str(action) for action in as_list(statement.get("Action"))]
            if "kms:DescribeKey" not in actions:
                continue
            conditions = statement.get("Condition") or {}
            string_equals = conditions.get("StringEquals") if isinstance(conditions, dict) else None
            if not isinstance(string_equals, dict):
                continue
            if string_equals.get("aws:SourceArn") != ctx.templates["trail_arn"]:
                continue
            resource = statement.get("Resource")
            if not isinstance(resource, str) or not resource:
                continue
            if resource != "*" and not resource.startswith(
                f"arn:{ctx.partition}:kms:{ctx.region}:{ctx.account_id}:key/"
            ):
                continue
            return True
        return False

    trails = model.by_type("aws_cloudtrail")
    if not trails:
        add("CLOUDTRAIL_HARDENING", "aws_cloudtrail", "no aws_cloudtrail in plan")
    for trail in trails:
        problem = None
        if trail.after.get("is_multi_region_trail") is not True:
            problem = "is_multi_region_trail must be true"
        elif trail.after.get("enable_log_file_validation") is not True:
            problem = "enable_log_file_validation must be true"
        elif not trail.after.get("s3_bucket_name"):
            problem = "s3_bucket_name must be set"
        elif not trail.after.get("kms_key_id") and (trail.address, "kms_key_id") not in tolerated_keys:
            problem = "CloudTrail must be encrypted with a CMK"
        if problem:
            add("CLOUDTRAIL_HARDENING", trail.address, problem)
            continue
        key_address = resolver.single(trail, "kms_key_id", required=False)
        if key_address is not None:
            key_instance = model.instances.get(key_address)
            if key_instance is None or key_instance.type != "aws_kms_key":
                add(
                    "CLOUDTRAIL_KEY_POLICY_DESCRIBE_MISSING",
                    trail.address,
                    f"CloudTrail CMK reference does not resolve to a plan KMS key: {key_address}",
                )
            elif not has_cloudtrail_describe_statement(key_instance.after.get("policy")):
                add(
                    "CLOUDTRAIL_KEY_POLICY_DESCRIBE_MISSING",
                    key_address,
                    "s3 CMK key policy is missing the CloudTrail kms:DescribeKey statement",
                )

    flow_logs = model.by_type("aws_flow_log")
    if not flow_logs:
        add(
            "FLOW_LOGS_MISSING",
            "aws_flow_log",
            "two flow logs required: cloud-watch-logs and s3, traffic_type ALL",
        )
    else:
        destination_types = {str(res.after.get("log_destination_type")) for res in flow_logs}
        if not {"cloud-watch-logs", "s3"} <= destination_types:
            add(
                "FLOW_LOGS_MISSING",
                "aws_flow_log",
                "two flow logs required: cloud-watch-logs and s3, traffic_type ALL",
            )
        for flow_log in flow_logs:
            if flow_log.after.get("traffic_type") != "ALL":
                add("FLOW_LOGS_MISSING", flow_log.address, "flow log traffic_type must be ALL")
            if (
                flow_log.after.get("log_destination_type") == "cloud-watch-logs"
                and not flow_log.after.get("iam_role_arn")
            ):
                add("FLOW_LOGS_MISSING", flow_log.address, "CloudWatch Logs flow log requires the Flow Logs role")
            if flow_log.after.get("log_destination_type") == "s3" and flow_log.after.get("iam_role_arn"):
                add("FLOW_LOGS_MISSING", flow_log.address, "S3 flow log must not use an IAM role")

    return {
        "findings": findings,
        "errors": errors,
        "tolerated_unknowns_used": sorted(set(tolerated_used)),
        "wildcard_exceptions_used": dict(sorted(exception_uses.items())),
        "resources_checked": len(resources),
        "resources_by_type": dict(sorted(Counter(r.type for r in resources).items())),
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


def make_gate_finding(item: dict) -> dict:
    message = str(item["message"])
    discriminator = hashlib.sha256(message.encode("utf-8")).hexdigest()[:16]
    return make_finding(
        scanner=TOOL,
        rule=item["rule"],
        severity="HIGH",
        path=item["path"],
        message=message,
        discriminator=discriminator,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--security-dir", required=True)
    parser.add_argument("--output-dir", default=None)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--plan", default=None)
    parser.add_argument("--self-check", action="store_true")
    parser.add_argument("--plan-fixtures", action="store_true")
    parser.add_argument("--policy-source", default="unspecified")
    parser.add_argument("--gate-policy-source", default="unspecified")
    parser.add_argument("--policy-metadata", default=None)
    parser.add_argument("--generated-dir", default=None)
    parser.add_argument("--summary-out", default=None)
    args = parser.parse_args()

    security_dir = Path(args.security_dir).resolve()
    output_dir = Path(args.output_dir).resolve() if args.output_dir else None
    policy = load_policy(security_dir)
    gate_cfg = policy.get("terraform_gate")
    findings: list[dict[str, Any]] = []
    errors: list[str] = []
    metadata: dict[str, Any] = {
        "policy_source": args.policy_source,
        "gate_policy_source": args.gate_policy_source,
        "policy_additions": {"wildcard_exceptions": [], "tolerated_unknowns": []},
        "mode": "plan",
    }
    if args.policy_metadata:
        try:
            preparation = json.loads(Path(args.policy_metadata).resolve().read_text(encoding="utf-8"))
            if isinstance(preparation, dict):
                metadata["policy_additions"] = {
                    "wildcard_exceptions": list(preparation.get("added_wildcard_exceptions") or []),
                    "tolerated_unknowns": list(preparation.get("added_tolerated_unknowns") or []),
                }
        except Exception as exc:  # noqa: BLE001
            errors.append(f"policy metadata unreadable: {type(exc).__name__}: {str(exc)[:160]}")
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
                findings.append(make_gate_finding(item))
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
    additions = metadata.get("policy_additions") or {}
    summary = {
        "status": status,
        "findings": len(findings),
        "errors": len(errors),
        "resources_checked": metadata.get("resources_checked", 0),
        "fixtures": len(metadata.get("fixtures") or []),
        "policy_source": metadata.get("policy_source"),
        "gate_policy_source": metadata.get("gate_policy_source"),
        "policy_additions": len(additions.get("wildcard_exceptions") or [])
        + len(additions.get("tolerated_unknowns") or []),
    }
    print(json.dumps(summary, sort_keys=True))
    return 1 if findings or errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
