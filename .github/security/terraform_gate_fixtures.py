"""Synthetic Terraform plan fixtures for the plan gate.

These fixtures are deterministic, contain no real values, and are generated in memory (plus the
committed port-variable HCL root that CI plans offline). They cover the positive baseline and one
negative variant per gate rule.
"""

from __future__ import annotations

import json
from typing import Any

ACCOUNT = "111122223333"
REGION = "us-east-1"
PREFIX = "fleetsec-staging"
BUCKET = f"{PREFIX}-logs"
LOG_GROUP = f"/{PREFIX}/vpc-flow-logs"
TRAIL = f"{PREFIX}-trail"
ROLE = f"{PREFIX}-vpc-flow-logs"

BUCKET_ARN = f"arn:aws:s3:::{BUCKET}"
LOG_GROUP_ARN = f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:{LOG_GROUP}"
TRAIL_ARN = f"arn:aws:cloudtrail:{REGION}:{ACCOUNT}:trail/{TRAIL}"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/{ROLE}"
ROOT_ARN = f"arn:aws:iam::{ACCOUNT}:root"
LOGS_SERVICE_ARN = f"arn:aws:logs:{REGION}:{ACCOUNT}:*"
FLOW_LOG_ARN = f"arn:aws:ec2:{REGION}:{ACCOUNT}:vpc-flow-log/*"
CTX = f"arn:aws:cloudtrail:*:{ACCOUNT}:trail/*"
KMS_SERVICE_ACTIONS = [
    "kms:Encrypt",
    "kms:Decrypt",
    "kms:ReEncryptFrom",
    "kms:ReEncryptTo",
    "kms:GenerateDataKey",
    "kms:GenerateDataKeyWithoutPlaintext",
    "kms:DescribeKey",
]


def s3_key_policy() -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "KeyAdministration",
                "Effect": "Allow",
                "Principal": {"AWS": ROOT_ARN},
                "Action": "kms:*",
                "Resource": "*",
            },
            {
                "Sid": "AllowCloudTrailEncryptLogs",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": ["kms:GenerateDataKey", "kms:GenerateDataKeyWithoutPlaintext"],
                "Resource": "*",
                "Condition": {
                    "StringEquals": {"aws:SourceArn": TRAIL_ARN},
                    "StringLike": {"kms:EncryptionContext:aws:cloudtrail:arn": CTX},
                },
            },
            {
                "Sid": "AllowCloudTrailDecryptLogs",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": ["kms:Decrypt"],
                "Resource": "*",
                "Condition": {
                    "StringEquals": {"aws:SourceArn": TRAIL_ARN},
                    "StringLike": {"kms:EncryptionContext:aws:cloudtrail:arn": CTX},
                },
            },
            {
                "Sid": "AllowVendedLogsDeliveryToS3",
                "Effect": "Allow",
                "Principal": {"Service": "delivery.logs.amazonaws.com"},
                "Action": KMS_SERVICE_ACTIONS,
                "Resource": "*",
                "Condition": {
                    "StringEquals": {"aws:SourceAccount": ACCOUNT},
                    "ArnLike": {"aws:SourceArn": LOGS_SERVICE_ARN},
                },
            },
        ],
    }


def logs_key_policy() -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "KeyAdministration",
                "Effect": "Allow",
                "Principal": {"AWS": ROOT_ARN},
                "Action": "kms:*",
                "Resource": "*",
            },
            {
                "Sid": "AllowCloudWatchLogsService",
                "Effect": "Allow",
                "Principal": {"Service": f"logs.{REGION}.amazonaws.com"},
                "Action": KMS_SERVICE_ACTIONS,
                "Resource": "*",
                "Condition": {"ArnEquals": {"kms:EncryptionContext:aws:logs:arn": LOG_GROUP_ARN}},
            },
            {
                "Sid": "AllowFlowLogsRole",
                "Effect": "Allow",
                "Principal": {"AWS": ROLE_ARN},
                "Action": KMS_SERVICE_ACTIONS,
                "Resource": "*",
                "Condition": {
                    "StringEquals": {"kms:ViaService": f"logs.{REGION}.amazonaws.com"},
                    "ArnEquals": {"kms:EncryptionContext:aws:logs:arn": LOG_GROUP_ARN},
                },
            },
        ],
    }


def bucket_policy() -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DenyInsecureTransport",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": [BUCKET_ARN, f"{BUCKET_ARN}/*"],
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            },
            {
                "Sid": "AWSCloudTrailAclCheck",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:GetBucketAcl",
                "Resource": BUCKET_ARN,
                "Condition": {"StringEquals": {"aws:SourceArn": TRAIL_ARN}},
            },
            {
                "Sid": "AWSCloudTrailWrite",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:PutObject",
                "Resource": f"{BUCKET_ARN}/AWSLogs/{ACCOUNT}/*",
                "Condition": {
                    "StringEquals": {
                        "s3:x-amz-acl": "bucket-owner-full-control",
                        "aws:SourceArn": TRAIL_ARN,
                    }
                },
            },
            {
                "Sid": "AWSLogDeliveryAclCheck",
                "Effect": "Allow",
                "Principal": {"Service": "delivery.logs.amazonaws.com"},
                "Action": ["s3:GetBucketAcl", "s3:ListBucket"],
                "Resource": BUCKET_ARN,
                "Condition": {
                    "StringEquals": {"aws:SourceAccount": ACCOUNT},
                    "ArnLike": {"aws:SourceArn": LOGS_SERVICE_ARN},
                },
            },
            {
                "Sid": "AWSLogDeliveryWrite",
                "Effect": "Allow",
                "Principal": {"Service": "delivery.logs.amazonaws.com"},
                "Action": "s3:PutObject",
                "Resource": f"{BUCKET_ARN}/AWSLogs/{ACCOUNT}/*",
                "Condition": {
                    "StringEquals": {
                        "s3:x-amz-acl": "bucket-owner-full-control",
                        "aws:SourceAccount": ACCOUNT,
                    },
                    "ArnLike": {"aws:SourceArn": LOGS_SERVICE_ARN},
                },
            },
        ],
    }


def assume_role_policy() -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "VpcFlowLogsAssumeRole",
                "Effect": "Allow",
                "Principal": {"Service": "vpc-flow-logs.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {
                    "StringEquals": {"aws:SourceAccount": ACCOUNT},
                    "ArnLike": {"aws:SourceArn": FLOW_LOG_ARN},
                },
            }
        ],
    }


def flow_logs_role_policy() -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowLogGroupScopedCreation",
                "Effect": "Allow",
                "Action": ["logs:CreateLogGroup"],
                "Resource": [LOG_GROUP_ARN],
            },
            {
                "Sid": "AllowLogStreamWrites",
                "Effect": "Allow",
                "Action": ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"],
                "Resource": [LOG_GROUP_ARN, f"{LOG_GROUP_ARN}:*"],
            },
            {
                "Sid": "AllowDescribeLogGroups",
                "Effect": "Allow",
                "Action": ["logs:DescribeLogGroups"],
                "Resource": "*",
            },
        ],
    }


def _res(
    rel: str,
    rtype: str,
    after: dict[str, Any] | None = None,
    after_unknown: dict[str, Any] | None = None,
    expressions: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    address = f"module.security_baseline.{rel}"
    change = {
        "address": address,
        "mode": "managed",
        "type": rtype,
        "name": rel.split(".")[-1],
        "change": {
            "actions": ["create"],
            "after": after or {},
            "after_unknown": after_unknown or {},
            "before": None,
        },
    }
    config = {
        "address": rel,
        "mode": "managed",
        "type": rtype,
        "name": rel.split(".")[-1],
        "expressions": expressions or {},
    }
    return change, config


def _tags(name: str, tier: str | None = None) -> dict[str, str]:
    tags = {"Project": "fleetsec", "ManagedBy": "terraform", "Environment": PREFIX, "Block": "4a", "Name": name}
    if tier:
        tags["Tier"] = tier
    return tags


def base_resources() -> list[tuple[dict[str, Any], dict[str, Any]]]:
    items: list[tuple[dict[str, Any], dict[str, Any]]] = []
    add = lambda rel, rtype, after=None, unknown=None, expr=None: items.append(  # noqa: E731
        _res(rel, rtype, after, unknown, expr)
    )

    add(
        "aws_iam_account_password_policy.main",
        "aws_iam_account_password_policy",
        {
            "minimum_password_length": 14,
            "max_password_age": 90,
            "password_reuse_prevention": 24,
            "allow_users_to_change_password": True,
            "require_lowercase_characters": True,
            "require_uppercase_characters": True,
            "require_numbers": True,
            "require_symbols": True,
        },
        {"expire_passwords": True, "hard_expiry": True, "id": True},
    )
    add(
        "aws_s3_account_public_access_block.main",
        "aws_s3_account_public_access_block",
        {
            "block_public_acls": True,
            "block_public_policy": True,
            "ignore_public_acls": True,
            "restrict_public_buckets": True,
        },
        {"account_id": True, "id": True},
    )
    add(
        "aws_s3_bucket.logs",
        "aws_s3_bucket",
        {"bucket": BUCKET, "object_lock_enabled": True, "force_destroy": False, "tags": _tags(BUCKET)},
        {
            "arn": True,
            "id": True,
            "object_lock_configuration": True,
            "versioning": True,
            "lifecycle_rule": True,
            "logging": True,
            "policy": True,
            "server_side_encryption_configuration": True,
            "acl": True,
            "bucket_domain_name": True,
            "bucket_prefix": True,
            "bucket_region": True,
            "bucket_regional_domain_name": True,
            "cors_rule": True,
            "grant": True,
            "hosted_zone_id": True,
            "replication_configuration": True,
            "request_payer": True,
            "website": True,
            "website_domain": True,
            "website_endpoint": True,
        },
        {"bucket": {"constant_value": BUCKET}, "object_lock_enabled": {"constant_value": True}},
    )
    add(
        "aws_s3_bucket_versioning.logs",
        "aws_s3_bucket_versioning",
        {"versioning_configuration": [{"status": "Enabled"}]},
        {"bucket": True, "id": True, "versioning_configuration": [{"mfa_delete": True}]},
    )
    add(
        "aws_s3_bucket_public_access_block.logs",
        "aws_s3_bucket_public_access_block",
        {
            "block_public_acls": True,
            "block_public_policy": True,
            "ignore_public_acls": True,
            "restrict_public_buckets": True,
        },
        {"bucket": True, "id": True},
    )
    add(
        "aws_s3_bucket_ownership_controls.logs",
        "aws_s3_bucket_ownership_controls",
        {"rule": [{"object_ownership": "BucketOwnerEnforced"}]},
        {"bucket": True, "id": True},
    )
    add(
        "aws_s3_bucket_server_side_encryption_configuration.logs",
        "aws_s3_bucket_server_side_encryption_configuration",
        {
            "rule": [
                {
                    "bucket_key_enabled": False,
                    "apply_server_side_encryption_by_default": [{"sse_algorithm": "aws:kms"}],
                }
            ]
        },
        {
            "bucket": True,
            "id": True,
            "rule": [
                {
                    "apply_server_side_encryption_by_default": [{"kms_master_key_id": True}],
                    "blocked_encryption_types": True,
                }
            ],
        },
        {
            "bucket": {"references": ["aws_s3_bucket.logs.id", "aws_s3_bucket.logs"]},
            "rule": [
                {
                    "apply_server_side_encryption_by_default": [
                        {"kms_master_key_id": {"references": ["aws_kms_key.s3.arn", "aws_kms_key.s3"]}}
                    ],
                    "bucket_key_enabled": {"constant_value": False},
                }
            ],
        },
    )
    add(
        "aws_s3_bucket_lifecycle_configuration.logs",
        "aws_s3_bucket_lifecycle_configuration",
        {
            "rule": [
                {
                    "id": "glacier-after-180-days",
                    "status": "Enabled",
                    "transition": [{"days": 180, "storage_class": "GLACIER"}],
                    "abort_incomplete_multipart_upload": [{"days_after_initiation": 7}],
                    "filter": [{}],
                }
            ]
        },
        {"bucket": True, "id": True, "expected_bucket_owner": True},
    )
    add(
        "aws_s3_bucket_object_lock_configuration.logs",
        "aws_s3_bucket_object_lock_configuration",
        {"rule": [{"default_retention": [{"mode": "COMPLIANCE", "days": 365}]}]},
        {"bucket": True, "id": True},
    )
    add(
        "aws_s3_bucket_policy.logs",
        "aws_s3_bucket_policy",
        {"policy": json.dumps(bucket_policy(), sort_keys=True)},
        {"bucket": True, "id": True},
    )
    add(
        "aws_kms_key.s3",
        "aws_kms_key",
        {
            "enable_key_rotation": True,
            "deletion_window_in_days": 30,
            "policy": json.dumps(s3_key_policy(), sort_keys=True),
        },
        {"arn": True, "id": True, "key_id": True, "multi_region": True, "rotation_period_in_days": True},
        {"policy": {"references": ["local.s3_key_policy"]}},
    )
    add(
        "aws_kms_key.logs",
        "aws_kms_key",
        {
            "enable_key_rotation": True,
            "deletion_window_in_days": 30,
            "policy": json.dumps(logs_key_policy(), sort_keys=True),
        },
        {"arn": True, "id": True, "key_id": True, "multi_region": True, "rotation_period_in_days": True},
        {"policy": {"references": ["local.logs_key_policy"]}},
    )
    add(
        "aws_cloudtrail.main",
        "aws_cloudtrail",
        {
            "name": TRAIL,
            "s3_bucket_name": BUCKET,
            "is_multi_region_trail": True,
            "enable_log_file_validation": True,
            "include_global_service_events": True,
        },
        {"arn": True, "kms_key_id": True, "id": True, "home_region": True, "sns_topic_arn": True},
        {"kms_key_id": {"references": ["aws_kms_key.s3.arn", "aws_kms_key.s3"]}},
    )
    add(
        "aws_cloudwatch_log_group.flow_logs",
        "aws_cloudwatch_log_group",
        {
            "name": LOG_GROUP,
            "retention_in_days": 365,
            "tags": _tags(LOG_GROUP),
        },
        {"arn": True, "id": True, "kms_key_id": True, "deletion_protection_enabled": True, "log_group_class": True},
        {"kms_key_id": {"references": ["aws_kms_key.logs.arn", "aws_kms_key.logs"]}},
    )
    add(
        "aws_iam_role.flow_logs",
        "aws_iam_role",
        {"name": ROLE, "assume_role_policy": json.dumps(assume_role_policy(), sort_keys=True)},
        {"arn": True, "id": True, "managed_policy_arns": True, "inline_policy": True, "create_date": True},
    )
    add(
        "aws_iam_role_policy.flow_logs",
        "aws_iam_role_policy",
        {"name": f"{ROLE}-policy", "policy": json.dumps(flow_logs_role_policy(), sort_keys=True)},
        {"role": True, "id": True, "name_prefix": True},
    )
    add(
        "aws_vpc.main",
        "aws_vpc",
        {"cidr_block": "10.20.0.0/16", "enable_dns_support": True, "enable_dns_hostnames": True},
        {"arn": True, "id": True, "default_network_acl_id": True, "default_route_table_id": True, "default_security_group_id": True},
    )
    for tier, azi, cidr in [
        ("public", "use1-az1", "10.20.0.0/24"),
        ("public", "use1-az4", "10.20.1.0/24"),
        ("app", "use1-az1", "10.20.10.0/24"),
        ("app", "use1-az4", "10.20.11.0/24"),
        ("data", "use1-az1", "10.20.20.0/24"),
        ("data", "use1-az4", "10.20.21.0/24"),
    ]:
        idx = 0 if azi == "use1-az1" else 1
        add(
            f"aws_subnet.{tier}[{idx}]",
            "aws_subnet",
            {
                "cidr_block": cidr,
                "availability_zone_id": azi,
                "map_public_ip_on_launch": False,
                "tags": _tags(f"{PREFIX}-{tier}-{idx}", tier),
            },
            {"arn": True, "id": True, "vpc_id": True, "availability_zone": True, "owner_id": True},
        )
    for tier in ("public", "app", "data"):
        add(
            f"aws_route_table.{tier}",
            "aws_route_table",
            {"tags": _tags(f"{PREFIX}-{tier}-rt", tier)},
            {"arn": True, "id": True, "vpc_id": True, "route": True, "owner_id": True},
        )
    add(
        "aws_internet_gateway.main",
        "aws_internet_gateway",
        {"tags": _tags(f"{PREFIX}-igw")},
        {"arn": True, "id": True, "vpc_id": True, "owner_id": True},
    )
    add(
        "aws_route.public_internet",
        "aws_route",
        {"destination_cidr_block": "0.0.0.0/0"},
        {"gateway_id": True, "route_table_id": True, "id": True},
        {
            "route_table_id": {"references": ["aws_route_table.public.id", "aws_route_table.public"]},
            "gateway_id": {"references": ["aws_internet_gateway.main.id", "aws_internet_gateway.main"]},
            "destination_cidr_block": {"constant_value": "0.0.0.0/0"},
        },
    )
    add(
        "aws_default_security_group.default",
        "aws_default_security_group",
        {"tags": _tags(f"{PREFIX}-default-sg")},
        {"arn": True, "id": True, "vpc_id": True, "ingress": True, "egress": True, "name": True, "owner_id": True},
        {"tags": {"references": ["local.common_tags"]}, "vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]}},
    )
    add(
        "aws_network_acl.data",
        "aws_network_acl",
        {"tags": _tags(f"{PREFIX}-data-nacl", "data")},
        {"arn": True, "id": True, "vpc_id": True, "subnet_ids": True, "ingress": True, "egress": True, "owner_id": True},
        {
            "subnet_ids": {"references": ["aws_subnet.data"]},
            "vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]},
            "tags": {"references": ["local.common_tags"]},
        },
    )
    add(
        "aws_flow_log.cloudwatch",
        "aws_flow_log",
        {
            "traffic_type": "ALL",
            "log_destination_type": "cloud-watch-logs",
            "log_destination": LOG_GROUP_ARN,
            "iam_role_arn": ROLE_ARN,
            "tags": _tags(f"{PREFIX}-flow-logs-cwl"),
        },
        {"arn": True, "id": True, "vpc_id": True, "log_format": True},
    )
    add(
        "aws_flow_log.s3",
        "aws_flow_log",
        {
            "traffic_type": "ALL",
            "log_destination_type": "s3",
            "log_destination": BUCKET_ARN,
            "iam_role_arn": None,
            "tags": _tags(f"{PREFIX}-flow-logs-s3"),
        },
        {"arn": True, "id": True, "vpc_id": True, "log_format": True},
    )
    return items


def build_plan(variant: str = "positive") -> dict[str, Any]:
    items = base_resources()

    def find(rel: str) -> dict[str, Any]:
        for change, _config in items:
            if change["address"] == f"module.security_baseline.{rel}":
                return change
        raise KeyError(rel)

    def find_config(rel: str) -> dict[str, Any]:
        for change, config in items:
            if change["address"] == f"module.security_baseline.{rel}":
                return config
        raise KeyError(rel)

    if variant == "positive":
        pass
    elif variant in ("port-22-literal", "port-variable"):
        items.append(
            _res(
                "aws_security_group.unsafe",
                "aws_security_group",
                {
                    "name": "unsafe",
                    "ingress": [
                        {
                            "from_port": 22,
                            "to_port": 22,
                            "protocol": "tcp",
                            "cidr_blocks": ["0.0.0.0/0"],
                            "ipv6_cidr_blocks": [],
                            "security_groups": [],
                            "self": False,
                            "prefix_list_ids": [],
                        }
                    ],
                    "egress": [],
                },
                {"id": True, "arn": True, "vpc_id": True},
                {"ingress": [{"from_port": {"references": ["var.ssh_port"]}, "to_port": {"references": ["var.ssh_port"]}}]},
            )
        )
    elif variant == "sg-open-ipv6":
        items.append(
            _res(
                "aws_security_group.unsafe_ipv6",
                "aws_security_group",
                {
                    "name": "unsafe-ipv6",
                    "ingress": [
                        {
                            "from_port": 22,
                            "to_port": 22,
                            "protocol": "tcp",
                            "cidr_blocks": [],
                            "ipv6_cidr_blocks": ["::/0"],
                        }
                    ],
                    "egress": [],
                },
                {"id": True, "arn": True, "vpc_id": True},
            )
        )
    elif variant == "default-sg-rules":
        change = find("aws_default_security_group.default")
        change["change"]["after"]["ingress"] = [
            {"from_port": 443, "to_port": 443, "protocol": "tcp", "cidr_blocks": ["10.0.0.0/8"]}
        ]
        change["change"]["after_unknown"].pop("ingress", None)
        find_config("aws_default_security_group.default")["expressions"]["ingress"] = [{"from_port": {"constant_value": 443}}]
    elif variant == "nacl-data-rules":
        change = find("aws_network_acl.data")
        change["change"]["after"]["ingress"] = [
            {"rule_no": 100, "action": "allow", "protocol": "tcp", "from_port": 5432, "to_port": 5432, "cidr_block": "10.20.10.0/24"}
        ]
        change["change"]["after_unknown"].pop("ingress", None)
        find_config("aws_network_acl.data")["expressions"]["ingress"] = [{"rule_no": {"constant_value": 100}}]
    elif variant == "wildcard-action":
        items.append(
            _res(
                "aws_iam_policy.extra",
                "aws_iam_policy",
                {
                    "name": "extra",
                    "policy": json.dumps(
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {"Sid": "BroadAction", "Effect": "Allow", "Action": "s3:*", "Resource": BUCKET_ARN}
                            ],
                        },
                        sort_keys=True,
                    )
                },
                {"arn": True, "id": True},
            )
        )
    elif variant == "wildcard-resource":
        items.append(
            _res(
                "aws_iam_policy.extra",
                "aws_iam_policy",
                {
                    "name": "extra",
                    "policy": json.dumps(
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Sid": "BroadResource",
                                    "Effect": "Allow",
                                    "Action": ["s3:GetObject"],
                                    "Resource": "*",
                                }
                            ],
                        },
                        sort_keys=True,
                    )
                },
                {"arn": True, "id": True},
            )
        )
    elif variant == "administrator-access":
        items.append(
            _res(
                "aws_iam_role_policy_attachment.admin",
                "aws_iam_role_policy_attachment",
                {
                    "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess",
                    "role": ROLE,
                },
                {"id": True},
            )
        )
    elif variant == "key-policy-wildcard-principal":
        change = find("aws_kms_key.s3")
        policy = json.loads(change["change"]["after"]["policy"])
        policy["Statement"][0]["Principal"] = {"AWS": "*"}
        change["change"]["after"]["policy"] = json.dumps(policy, sort_keys=True)
    elif variant == "unknown-security-value":
        items.append(
            _res(
                "aws_security_group.unknown",
                "aws_security_group",
                {"name": "unknown", "ingress": [], "egress": []},
                {"id": True, "ingress": True, "egress": True, "vpc_id": True},
            )
        )
    elif variant == "password-policy-weak":
        change = find("aws_iam_account_password_policy.main")
        change["change"]["after"]["max_password_age"] = 365
    elif variant == "bpa-flag":
        change = find("aws_s3_bucket_public_access_block.logs")
        change["change"]["after"]["restrict_public_buckets"] = False
    elif variant == "kms-rotation":
        change = find("aws_kms_key.logs")
        change["change"]["after"]["enable_key_rotation"] = False
    elif variant == "igw-route-app":
        items.append(
            _res(
                "aws_route.app_internet",
                "aws_route",
                {"destination_cidr_block": "0.0.0.0/0"},
                {"gateway_id": True, "route_table_id": True, "id": True},
                {
                    "route_table_id": {"references": ["aws_route_table.app.id", "aws_route_table.app"]},
                    "gateway_id": {"references": ["aws_internet_gateway.main.id", "aws_internet_gateway.main"]},
                    "destination_cidr_block": {"constant_value": "0.0.0.0/0"},
                },
            )
        )
    elif variant == "flow-logs-missing":
        items = [item for item in items if item[0]["address"] != "module.security_baseline.aws_flow_log.s3"]
    elif variant == "tls-deny-missing":
        change = find("aws_s3_bucket_policy.logs")
        policy = json.loads(change["change"]["after"]["policy"])
        policy["Statement"] = [s for s in policy["Statement"] if s["Sid"] != "DenyInsecureTransport"]
        change["change"]["after"]["policy"] = json.dumps(policy, sort_keys=True)
    elif variant == "cloudtrail-multi-region-false":
        change = find("aws_cloudtrail.main")
        change["change"]["after"]["is_multi_region_trail"] = False
    else:
        raise KeyError(f"unknown gate fixture variant: {variant}")

    changes = [change for change, _config in items]
    configs = [config for _change, config in items]
    return {
        "format_version": "1.2",
        "terraform_version": "1.17.3",
        "resource_changes": changes,
        "configuration": {
            "root_module": {"module_calls": {"security_baseline": {"module": {"resources": configs}}}}
        },
    }

