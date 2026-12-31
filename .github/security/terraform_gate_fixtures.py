"""Synthetic Terraform plan fixtures for the plan gate.

These fixtures are deterministic, contain no real values, and mirror the real module's expanded
addresses (two Availability Zones, counted instances [0] and [1], count.index references and
splats). They cover the positive baseline and one negative variant per gate rule.
"""

from __future__ import annotations

import json
from typing import Any

ACCOUNT = "111122223333"
REGION = "us-east-1"
PREFIX = "fleetsec-staging"
BUCKET = f"{PREFIX}-logs"
FORENSIC_BUCKET = f"{PREFIX}-forensic"
LOG_GROUP = f"/{PREFIX}/vpc-flow-logs"
TRAIL = f"{PREFIX}-trail"
ROLE = f"{PREFIX}-vpc-flow-logs"

BUCKET_ARN = f"arn:aws:s3:::{BUCKET}"
FORENSIC_BUCKET_ARN = f"arn:aws:s3:::{FORENSIC_BUCKET}"
LOG_GROUP_ARN = f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:{LOG_GROUP}"
TRAIL_ARN = f"arn:aws:cloudtrail:{REGION}:{ACCOUNT}:trail/{TRAIL}"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/{ROLE}"
ROOT_ARN = f"arn:aws:iam::{ACCOUNT}:root"
LOGS_SERVICE_ARN = f"arn:aws:logs:{REGION}:{ACCOUNT}:*"
FLOW_LOG_ARN = f"arn:aws:ec2:{REGION}:{ACCOUNT}:vpc-flow-log/*"
RDS_IDENTIFIER = f"{PREFIX}-pg"
RDS_PARAM_GROUP = f"{PREFIX}-postgres18"
RDS_SUBNET_GROUP = f"{PREFIX}-data"
RDS_MONITORING_ROLE = f"{PREFIX}-rds-monitoring"
RDS_LOG_GROUP = f"/aws/rds/instance/{RDS_IDENTIFIER}/postgresql"
RDS_LOG_GROUP_ARN = f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:{RDS_LOG_GROUP}"
RDS_MONITORING_ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/{RDS_MONITORING_ROLE}"
RDS_INSTANCE_ARN = f"arn:aws:rds:{REGION}:{ACCOUNT}:db:{RDS_IDENTIFIER}"
RDS_SERVICE_ENDPOINT = f"rds.{REGION}.amazonaws.com"
SECRETS_ENDPOINT = f"secretsmanager.{REGION}.amazonaws.com"
ECR_ENDPOINT = f"ecr.{REGION}.amazonaws.com"
ECR_REPOSITORY = f"{PREFIX}-api"
DYNAMODB_ENDPOINT = f"dynamodb.{REGION}.amazonaws.com"
DYNAMODB_TABLE = f"{PREFIX}-rate-limits"
ENDPOINTS_SG = f"{PREFIX}-endpoints"
TASKS_SG = f"{PREFIX}-tasks"
ECS_EXECUTION_ROLE = f"{PREFIX}-ecs-execution"
ECS_TASK_ROLE = f"{PREFIX}-ecs-task"
ECS_TASK_ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/{ECS_TASK_ROLE}"
ECR_REPOSITORY_ARN = f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/{ECR_REPOSITORY}"
DYNAMODB_TABLE_ARN = f"arn:aws:dynamodb:{REGION}:{ACCOUNT}:table/{DYNAMODB_TABLE}"
ECS_TASK_LOG_GROUP = f"/{PREFIX}/ecs/app"
ECS_TASK_LOG_GROUP_ARN = f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:{ECS_TASK_LOG_GROUP}"
ECS_SOURCE_ARN_SCOPE = f"arn:aws:ecs:{REGION}:{ACCOUNT}:*"
ECS_CLUSTER = f"{PREFIX}-cluster"
ECS_EXEC_LOG_GROUP = f"/{PREFIX}/ecs/exec"
ECS_EXEC_LOG_GROUP_ARN = f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:{ECS_EXEC_LOG_GROUP}"
ECS_IMAGE_URI = f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com/{ECR_REPOSITORY}:1.0.0"
CLOUDTRAIL_LOG_GROUP = f"/{PREFIX}/cloudtrail"
CLOUDTRAIL_LOG_GROUP_ARN = f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:{CLOUDTRAIL_LOG_GROUP}"
CLOUDTRAIL_ROLE = f"{PREFIX}-cloudtrail-logs"
CLOUDTRAIL_ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/{CLOUDTRAIL_ROLE}"
ROOT_LOGIN_ALARM_ARN = f"arn:aws:cloudwatch:{REGION}:{ACCOUNT}:alarm:{PREFIX}-cloudwatch-1-root-login-alarm"
IAM_POLICY_CHANGES_ALARM_ARN = f"arn:aws:cloudwatch:{REGION}:{ACCOUNT}:alarm:{PREFIX}-cloudwatch-4-iam-policy-changes-alarm"
SECURITY_GROUP_CHANGES_ALARM_ARN = f"arn:aws:cloudwatch:{REGION}:{ACCOUNT}:alarm:{PREFIX}-cloudwatch-10-security-group-changes-alarm"
DISABLE_KEY_ROTATION_ALARM_ARN = f"arn:aws:cloudwatch:{REGION}:{ACCOUNT}:alarm:{PREFIX}-disable-key-rotation-alarm"
CLOUDFRONT_PREFIX_LIST_ID = "pl-0a1b2c3d4e5f67890"
HOSTED_ZONE_ID = "Z0123456789ABCDEFGHIJ"
VIEWER_DOMAIN_NAME = "app.fleetsec.example.test"
ORIGIN_DOMAIN_NAME = "origin.fleetsec.example.test"
ALB_SG = f"{PREFIX}-alb"
JWT_SECRET_NAME = f"{PREFIX}-jwt-signing-key"
HMAC_SECRET_NAME = f"{PREFIX}-auth-account-hmac-key"
FLEETPAY_SECRET_NAME = f"{PREFIX}-fleetpay-api-key"
KMS_SERVICE_ACTIONS = [
    "kms:Encrypt",
    "kms:Decrypt",
    "kms:ReEncryptFrom",
    "kms:ReEncryptTo",
    "kms:GenerateDataKey",
    "kms:GenerateDataKeyWithoutPlaintext",
    "kms:DescribeKey",
]


def s3_key_policy(include_describe: bool = True) -> dict[str, Any]:
    statements: list[dict[str, Any]] = [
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
                "StringLike": {"kms:EncryptionContext:aws:cloudtrail:arn": TRAIL_ARN},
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
                "StringLike": {"kms:EncryptionContext:aws:cloudtrail:arn": TRAIL_ARN},
            },
        },
    ]
    if include_describe:
        statements.append(
            {
                "Sid": "AllowCloudTrailDescribeKey",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "kms:DescribeKey",
                "Resource": "*",
                "Condition": {"StringEquals": {"aws:SourceArn": TRAIL_ARN}},
            }
        )
    statements.append(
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
        }
    )
    statements.append(
        {
            "Sid": "AllowAwsConfigDelivery",
            "Effect": "Allow",
            "Principal": {"Service": "config.amazonaws.com"},
            "Action": ["kms:Decrypt", "kms:GenerateDataKey"],
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:SourceAccount": ACCOUNT}},
        }
    )
    return {"Version": "2012-10-17", "Statement": statements}


def rds_key_policy() -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "KeyAdministration4b",
                "Effect": "Allow",
                "Principal": {"AWS": ROOT_ARN},
                "Action": "kms:*",
                "Resource": "*",
            },
        ],
    }


def ecs_key_policy() -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "KeyAdministration4b",
                "Effect": "Allow",
                "Principal": {"AWS": ROOT_ARN},
                "Action": "kms:*",
                "Resource": "*",
            },
            {
                "Sid": "AllowFargateGenerateDataKey",
                "Effect": "Allow",
                "Principal": {"Service": "fargate.amazonaws.com"},
                "Action": ["kms:GenerateDataKeyWithoutPlaintext"],
                "Resource": "*",
                "Condition": {
                    "StringEquals": {
                        "kms:EncryptionContext:aws:ecs:clusterAccount": ACCOUNT,
                        "kms:EncryptionContext:aws:ecs:clusterName": ECS_CLUSTER,
                    }
                },
            },
            {
                "Sid": "AllowFargateCreateGrant",
                "Effect": "Allow",
                "Principal": {"Service": "fargate.amazonaws.com"},
                "Action": ["kms:CreateGrant"],
                "Resource": "*",
                "Condition": {
                    "StringEquals": {
                        "kms:EncryptionContext:aws:ecs:clusterAccount": ACCOUNT,
                        "kms:EncryptionContext:aws:ecs:clusterName": ECS_CLUSTER,
                    },
                    "ForAllValues:StringEquals": {"kms:GrantOperations": ["Decrypt"]},
                },
            },
        ],
    }


def dynamodb_key_policy() -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "KeyAdministration4b",
                "Effect": "Allow",
                "Principal": {"AWS": ROOT_ARN},
                "Action": "kms:*",
                "Resource": "*",
            },
            {
                "Sid": "AllowTaskRoleTableUse",
                "Effect": "Allow",
                "Principal": {"AWS": ECS_TASK_ROLE_ARN},
                "Action": ["kms:Decrypt"],
                "Resource": "*",
                "Condition": {
                    "StringEquals": {
                        "kms:ViaService": DYNAMODB_ENDPOINT,
                        "kms:EncryptionContext:aws:dynamodb:tableName": DYNAMODB_TABLE,
                        "kms:EncryptionContext:aws:dynamodb:subscriberId": ACCOUNT,
                    }
                },
            },
        ],
    }


def ecs_tasks_trust_policy() -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "EcsTasksAssumeRole",
                "Effect": "Allow",
                "Principal": {"Service": "ecs-tasks.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {
                    "StringEquals": {"aws:SourceAccount": ACCOUNT},
                    "ArnLike": {"aws:SourceArn": ECS_SOURCE_ARN_SCOPE},
                },
            }
        ],
    }


def ecs_execution_base_policy() -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowEcrAuthorizationToken",
                "Effect": "Allow",
                "Action": ["ecr:GetAuthorizationToken"],
                "Resource": "*",
            },
            {
                "Sid": "AllowEcrRepositoryPull",
                "Effect": "Allow",
                "Action": [
                    "ecr:BatchCheckLayerAvailability",
                    "ecr:BatchGetImage",
                    "ecr:GetDownloadUrlForLayer",
                ],
                "Resource": [ECR_REPOSITORY_ARN],
            },
            {
                "Sid": "AllowEcsTaskLogWrites",
                "Effect": "Allow",
                "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": [ECS_TASK_LOG_GROUP_ARN, f"{ECS_TASK_LOG_GROUP_ARN}:*"],
            },
        ],
    }


def ecs_task_role_policy() -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowRateLimitTableDataOperations",
                "Effect": "Allow",
                "Action": ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:DeleteItem"],
                "Resource": [DYNAMODB_TABLE_ARN],
            }
        ],
    }


def ecr_key_policy() -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "KeyAdministration4b",
                "Effect": "Allow",
                "Principal": {"AWS": ROOT_ARN},
                "Action": "kms:*",
                "Resource": "*",
            },
        ],
    }


def secrets_key_policy() -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "KeyAdministration4b",
                "Effect": "Allow",
                "Principal": {"AWS": ROOT_ARN},
                "Action": "kms:*",
                "Resource": "*",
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
            {
                "Sid": "AllowCloudWatchLogsRds",
                "Effect": "Allow",
                "Principal": {"Service": f"logs.{REGION}.amazonaws.com"},
                "Action": KMS_SERVICE_ACTIONS,
                "Resource": "*",
                "Condition": {"ArnEquals": {"kms:EncryptionContext:aws:logs:arn": RDS_LOG_GROUP_ARN}},
            },
            {
                "Sid": "AllowCloudWatchLogsEcsApp",
                "Effect": "Allow",
                "Principal": {"Service": f"logs.{REGION}.amazonaws.com"},
                "Action": KMS_SERVICE_ACTIONS,
                "Resource": "*",
                "Condition": {"ArnEquals": {"kms:EncryptionContext:aws:logs:arn": ECS_TASK_LOG_GROUP_ARN}},
            },
            {
                "Sid": "AllowCloudWatchLogsEcsExec",
                "Effect": "Allow",
                "Principal": {"Service": f"logs.{REGION}.amazonaws.com"},
                "Action": KMS_SERVICE_ACTIONS,
                "Resource": "*",
                "Condition": {"ArnEquals": {"kms:EncryptionContext:aws:logs:arn": ECS_EXEC_LOG_GROUP_ARN}},
            },
            {
                "Sid": "AllowEcsExecutionRoleLogs",
                "Effect": "Allow",
                "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT}:role/{ECS_EXECUTION_ROLE}"},
                "Action": KMS_SERVICE_ACTIONS,
                "Resource": "*",
                "Condition": {
                    "StringEquals": {"kms:ViaService": f"logs.{REGION}.amazonaws.com"},
                    "ArnEquals": {"kms:EncryptionContext:aws:logs:arn": ECS_TASK_LOG_GROUP_ARN},
                },
            },
            {
                "Sid": "AllowCloudWatchLogsCloudTrail",
                "Effect": "Allow",
                "Principal": {"Service": f"logs.{REGION}.amazonaws.com"},
                "Action": KMS_SERVICE_ACTIONS,
                "Resource": "*",
                "Condition": {"ArnEquals": {"kms:EncryptionContext:aws:logs:arn": CLOUDTRAIL_LOG_GROUP_ARN}},
            },
        ],
    }


def alerts_key_policy() -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "KeyAdministration4c",
                "Effect": "Allow",
                "Principal": {"AWS": ROOT_ARN},
                "Action": "kms:*",
                "Resource": "*",
            },
            {
                "Sid": "AllowCloudWatchAlarmsSnsPublish",
                "Effect": "Allow",
                "Principal": {"Service": "cloudwatch.amazonaws.com"},
                "Action": ["kms:GenerateDataKey*", "kms:Decrypt"],
                "Resource": "*",
                "Condition": {
                    "StringEquals": {"aws:SourceAccount": ACCOUNT},
                    "ArnEquals": {
                        "aws:SourceArn": [
                            ROOT_LOGIN_ALARM_ARN,
                            IAM_POLICY_CHANGES_ALARM_ARN,
                            SECURITY_GROUP_CHANGES_ALARM_ARN,
                            DISABLE_KEY_ROTATION_ALARM_ARN,
                        ]
                    },
                },
            },
            {
                "Sid": "AllowEventBridgeSnsPublish",
                "Effect": "Allow",
                "Principal": {"Service": "events.amazonaws.com"},
                "Action": ["kms:GenerateDataKey*", "kms:Decrypt"],
                "Resource": "*",
            },
        ],
    }


def bucket_policy(bucket_arn: str = BUCKET_ARN, account: str = ACCOUNT) -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DenyInsecureTransport",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": [bucket_arn, f"{bucket_arn}/*"],
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            },
            {
                "Sid": "AWSCloudTrailAclCheck",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:GetBucketAcl",
                "Resource": bucket_arn,
                "Condition": {"StringEquals": {"aws:SourceArn": TRAIL_ARN}},
            },
            {
                "Sid": "AWSCloudTrailWrite",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:PutObject",
                "Resource": f"{bucket_arn}/AWSLogs/{account}/*",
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
                "Resource": bucket_arn,
                "Condition": {
                    "StringEquals": {"aws:SourceAccount": account},
                    "ArnLike": {"aws:SourceArn": LOGS_SERVICE_ARN},
                },
            },
            {
                "Sid": "AWSLogDeliveryWrite",
                "Effect": "Allow",
                "Principal": {"Service": "delivery.logs.amazonaws.com"},
                "Action": "s3:PutObject",
                "Resource": f"{bucket_arn}/AWSLogs/{account}/*",
                "Condition": {
                    "StringEquals": {
                        "s3:x-amz-acl": "bucket-owner-full-control",
                        "aws:SourceAccount": account,
                    },
                    "ArnLike": {"aws:SourceArn": LOGS_SERVICE_ARN},
                },
            },
            {
                "Sid": "AWSConfigBucketPermissionsCheck",
                "Effect": "Allow",
                "Principal": {"Service": "config.amazonaws.com"},
                "Action": "s3:GetBucketAcl",
                "Resource": bucket_arn,
                "Condition": {"StringEquals": {"aws:SourceAccount": account}},
            },
            {
                "Sid": "AWSConfigBucketExistenceCheck",
                "Effect": "Allow",
                "Principal": {"Service": "config.amazonaws.com"},
                "Action": "s3:ListBucket",
                "Resource": bucket_arn,
                "Condition": {"StringEquals": {"aws:SourceAccount": account}},
            },
            {
                "Sid": "AWSConfigBucketDelivery",
                "Effect": "Allow",
                "Principal": {"Service": "config.amazonaws.com"},
                "Action": "s3:PutObject",
                "Resource": f"{bucket_arn}/config/AWSLogs/{account}/Config/*",
                "Condition": {
                    "StringEquals": {
                        "s3:x-amz-acl": "bucket-owner-full-control",
                        "aws:SourceAccount": account,
                    }
                },
            },
        ],
    }


def forensic_bucket_policy(bucket_arn: str = FORENSIC_BUCKET_ARN) -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DenyForensicInsecureTransport",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": [bucket_arn, f"{bucket_arn}/*"],
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            },
            {
                "Sid": "DenyForensicVersionDeletion",
                "Effect": "Deny",
                "Principal": "*",
                "Action": ["s3:DeleteObject", "s3:DeleteObjectVersion"],
                "Resource": [bucket_arn, f"{bucket_arn}/*"],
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


def cloudtrail_assume_role_policy() -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "CloudTrailCloudWatchLogsAssumeRole",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {
                    "StringEquals": {"aws:SourceAccount": ACCOUNT},
                    "ArnEquals": {"aws:SourceArn": TRAIL_ARN},
                },
            }
        ],
    }


def cloudtrail_logs_role_policy() -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowCloudTrailLogWrites",
                "Effect": "Allow",
                "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": [CLOUDTRAIL_LOG_GROUP_ARN, f"{CLOUDTRAIL_LOG_GROUP_ARN}:log-stream:*"],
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


def _tags(name: str, tier: str | None = None) -> dict[str, str]:
    tags = {"Project": "fleetsec", "ManagedBy": "terraform", "Environment": PREFIX, "Block": "4a", "Name": name}
    if tier:
        tags["Tier"] = tier
    return tags


def _config(rel: str, rtype: str, expressions: dict[str, Any] | None = None, count: bool = False) -> dict[str, Any]:
    config: dict[str, Any] = {
        "address": rel,
        "mode": "managed",
        "type": rtype,
        "name": rel.split(".")[-1],
        "expressions": expressions or {},
    }
    if count:
        config["count_expression"] = {"references": ["local.subnet_count"]}
    return config


def _change(
    rel: str,
    rtype: str,
    after: dict[str, Any] | None = None,
    after_unknown: dict[str, Any] | None = None,
    index: int | None = None,
    actions: list[str] | None = None,
) -> dict[str, Any]:
    address = f"module.security_baseline.{rel}" + (f"[{index}]" if index is not None else "")
    change: dict[str, Any] = {
        "address": address,
        "mode": "managed",
        "type": rtype,
        "name": rel.split(".")[-1],
        "change": {
            "actions": actions or ["create"],
            "after": after if after is not None else {},
            "after_unknown": after_unknown or {},
            "before": None,
        },
    }
    if index is not None:
        change["index"] = index
    return change


def base_resources() -> tuple[list[dict[str, Any]], dict[str, dict[str, Any]]]:
    changes: list[dict[str, Any]] = []
    configs: dict[str, dict[str, Any]] = {}

    def add(
        rel: str,
        rtype: str,
        after: dict[str, Any] | None = None,
        unknown: dict[str, Any] | None = None,
        expr: dict[str, Any] | None = None,
        count: bool = False,
    ) -> None:
        changes.append(_change(rel, rtype, after, unknown))
        configs[rel] = _config(rel, rtype, expr, count=count)

    def add_indexed(
        rel: str,
        rtype: str,
        index: int,
        after: dict[str, Any],
        unknown: dict[str, Any],
        expr: dict[str, Any],
        count: bool = True,
    ) -> None:
        changes.append(_change(rel, rtype, after, unknown, index=index))
        if rel not in configs:
            configs[rel] = _config(rel, rtype, expr, count=count)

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
        {"bucket": {"references": ["local.logs_bucket_name"]}},
    )
    add(
        "aws_s3_bucket_versioning.logs",
        "aws_s3_bucket_versioning",
        {"versioning_configuration": [{"status": "Enabled"}]},
        {"bucket": True, "id": True, "versioning_configuration": [{"mfa_delete": True}]},
        {"bucket": {"references": ["aws_s3_bucket.logs.id", "aws_s3_bucket.logs"]}},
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
        {"bucket": {"references": ["aws_s3_bucket.logs.id", "aws_s3_bucket.logs"]}},
    )
    add(
        "aws_s3_bucket_ownership_controls.logs",
        "aws_s3_bucket_ownership_controls",
        {"rule": [{"object_ownership": "BucketOwnerEnforced"}]},
        {"bucket": True, "id": True},
        {"bucket": {"references": ["aws_s3_bucket.logs.id", "aws_s3_bucket.logs"]}},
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
        {"bucket": {"references": ["aws_s3_bucket.logs.id", "aws_s3_bucket.logs"]}},
    )
    add(
        "aws_s3_bucket_object_lock_configuration.logs",
        "aws_s3_bucket_object_lock_configuration",
        {"rule": [{"default_retention": [{"mode": "COMPLIANCE", "days": 365}]}]},
        {"bucket": True, "id": True},
        {"bucket": {"references": ["aws_s3_bucket.logs.id", "aws_s3_bucket.logs"]}},
    )
    add(
        "aws_s3_bucket_policy.logs",
        "aws_s3_bucket_policy",
        {"policy": json.dumps(bucket_policy(), sort_keys=True)},
        {"bucket": True, "id": True},
        {"bucket": {"references": ["aws_s3_bucket.logs.id", "aws_s3_bucket.logs"]}},
    )
    add(
        "aws_s3_bucket.forensic",
        "aws_s3_bucket",
        {"bucket": FORENSIC_BUCKET, "object_lock_enabled": True, "force_destroy": False, "tags": _tags(FORENSIC_BUCKET)},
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
        {"bucket": {"references": ["local.forensic_bucket_name"]}},
    )
    add(
        "aws_s3_bucket_versioning.forensic",
        "aws_s3_bucket_versioning",
        {"versioning_configuration": [{"status": "Enabled"}]},
        {"bucket": True, "id": True, "versioning_configuration": [{"mfa_delete": True}]},
        {"bucket": {"references": ["aws_s3_bucket.forensic.id", "aws_s3_bucket.forensic"]}},
    )
    add(
        "aws_s3_bucket_public_access_block.forensic",
        "aws_s3_bucket_public_access_block",
        {
            "block_public_acls": True,
            "block_public_policy": True,
            "ignore_public_acls": True,
            "restrict_public_buckets": True,
        },
        {"bucket": True, "id": True},
        {"bucket": {"references": ["aws_s3_bucket.forensic.id", "aws_s3_bucket.forensic"]}},
    )
    add(
        "aws_s3_bucket_ownership_controls.forensic",
        "aws_s3_bucket_ownership_controls",
        {"rule": [{"object_ownership": "BucketOwnerEnforced"}]},
        {"bucket": True, "id": True},
        {"bucket": {"references": ["aws_s3_bucket.forensic.id", "aws_s3_bucket.forensic"]}},
    )
    add(
        "aws_s3_bucket_server_side_encryption_configuration.forensic",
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
            "bucket": {"references": ["aws_s3_bucket.forensic.id", "aws_s3_bucket.forensic"]},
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
        "aws_s3_bucket_lifecycle_configuration.forensic",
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
        {"bucket": {"references": ["aws_s3_bucket.forensic.id", "aws_s3_bucket.forensic"]}},
    )
    add(
        "aws_s3_bucket_object_lock_configuration.forensic",
        "aws_s3_bucket_object_lock_configuration",
        {"rule": [{"default_retention": [{"mode": "COMPLIANCE", "days": 365}]}]},
        {"bucket": True, "id": True},
        {"bucket": {"references": ["aws_s3_bucket.forensic.id", "aws_s3_bucket.forensic"]}},
    )
    add(
        "aws_s3_bucket_policy.forensic",
        "aws_s3_bucket_policy",
        {"policy": json.dumps(forensic_bucket_policy(), sort_keys=True)},
        {"bucket": True, "id": True},
        {"bucket": {"references": ["aws_s3_bucket.forensic.id", "aws_s3_bucket.forensic"]}},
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
        "aws_kms_key.alerts",
        "aws_kms_key",
        {
            "enable_key_rotation": True,
            "deletion_window_in_days": 30,
            "policy": json.dumps(alerts_key_policy(), sort_keys=True),
        },
        {"arn": True, "id": True, "key_id": True, "multi_region": True, "rotation_period_in_days": True},
        {"policy": {"references": ["local.alerts_key_policy"]}},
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
            "tags": _tags(TRAIL),
        },
        {"arn": True, "kms_key_id": True, "id": True, "home_region": True, "sns_topic_arn": True},
        {
            "kms_key_id": {"references": ["aws_kms_key.s3.arn", "aws_kms_key.s3"]},
            "name": {"references": ["local.trail_name"]},
            "s3_bucket_name": {"references": ["local.logs_bucket_name"]},
        },
    )
    add(
        "aws_kms_key.rds",
        "aws_kms_key",
        {
            "enable_key_rotation": True,
            "deletion_window_in_days": 30,
            "policy": json.dumps(rds_key_policy(), sort_keys=True),
        },
        {"arn": True, "id": True, "key_id": True, "multi_region": True, "rotation_period_in_days": True},
        {"policy": {"references": ["local.rds_key_policy"]}},
    )
    add(
        "aws_db_parameter_group.postgres18",
        "aws_db_parameter_group",
        {
            "name": RDS_PARAM_GROUP,
            "family": "postgres18",
            "description": f"{PREFIX} PostgreSQL 18 parameters",
            "parameter": [
                {"name": "rds.force_ssl", "value": "1"},
                {"name": "log_connections", "value": "1"},
                {"name": "log_statement", "value": "ddl"},
            ],
            "tags": _tags(RDS_PARAM_GROUP),
        },
        {"arn": True, "id": True},
    )
    add(
        "aws_db_subnet_group.data",
        "aws_db_subnet_group",
        {"name": RDS_SUBNET_GROUP, "tags": _tags(RDS_SUBNET_GROUP, "data")},
        {"arn": True, "id": True, "vpc_id": True, "subnet_ids": True, "description": True},
        {"subnet_ids": {"references": ["aws_subnet.data"]}},
    )
    add(
        "aws_security_group.rds",
        "aws_security_group",
        {
            "name": f"{PREFIX}-rds",
            "description": f"{PREFIX} RDS security group with no ingress or egress rules",
            "ingress": [],
            "egress": [],
            "tags": _tags(f"{PREFIX}-rds", "data"),
        },
        {"arn": True, "id": True, "owner_id": True, "name_prefix": True, "vpc_id": True},
        {
            "vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]},
            "ingress": {"constant_value": []},
            "egress": {"constant_value": []},
        },
    )
    add(
        "aws_cloudwatch_log_group.rds_postgresql",
        "aws_cloudwatch_log_group",
        {"name": RDS_LOG_GROUP, "retention_in_days": 365, "tags": _tags(RDS_LOG_GROUP)},
        {"arn": True, "id": True, "kms_key_id": True, "deletion_protection_enabled": True, "log_group_class": True},
        {"kms_key_id": {"references": ["aws_kms_key.logs.arn", "aws_kms_key.logs"]}},
    )
    add(
        "aws_iam_role.rds_monitoring",
        "aws_iam_role",
        {
            "name": RDS_MONITORING_ROLE,
            "assume_role_policy": json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "RdsEnhancedMonitoringAssumeRole",
                            "Effect": "Allow",
                            "Principal": {"Service": "monitoring.rds.amazonaws.com"},
                            "Action": "sts:AssumeRole",
                            "Condition": {
                                "StringEquals": {"aws:SourceAccount": ACCOUNT},
                                "ArnEquals": {"aws:SourceArn": RDS_INSTANCE_ARN},
                            },
                        }
                    ],
                },
                sort_keys=True,
            ),
            "tags": _tags(RDS_MONITORING_ROLE),
        },
        {"arn": True, "id": True, "managed_policy_arns": True, "inline_policy": True, "create_date": True},
        {},
    )
    add(
        "aws_iam_role_policy_attachment.rds_monitoring",
        "aws_iam_role_policy_attachment",
        {"policy_arn": "arn:aws:iam::aws:policy/service-role/AmazonRDSEnhancedMonitoringRole"},
        {"id": True, "role": True},
        {"role": {"references": ["aws_iam_role.rds_monitoring.name", "aws_iam_role.rds_monitoring"]}},
    )
    add(
        "aws_db_instance.main",
        "aws_db_instance",
        {
            "identifier": RDS_IDENTIFIER,
            "engine": "postgres",
            "engine_version": "18.7",
            "instance_class": "db.m9g.large",
            "allocated_storage": 20,
            "max_allocated_storage": 0,
            "storage_type": "gp3",
            "storage_encrypted": True,
            "multi_az": True,
            "publicly_accessible": False,
            "port": 5432,
            "ca_cert_identifier": "rds-ca-rsa2048-g1",
            "auto_minor_version_upgrade": True,
            "username": "fleetsec",
            "db_name": "fleetsec",
            "manage_master_user_password": True,
            "backup_retention_period": 7,
            "deletion_protection": True,
            "skip_final_snapshot": False,
            "final_snapshot_identifier": f"{RDS_IDENTIFIER}-final",
            "copy_tags_to_snapshot": True,
            "iam_database_authentication_enabled": True,
            "parameter_group_name": RDS_PARAM_GROUP,
            "db_subnet_group_name": RDS_SUBNET_GROUP,
            "monitoring_interval": 60,
            "database_insights_mode": "standard",
            "performance_insights_enabled": True,
            "performance_insights_retention_period": 7,
            "tags": _tags(RDS_IDENTIFIER, "data"),
        },
        {
            "address": True,
            "arn": True,
            "id": True,
            "kms_key_id": True,
            "performance_insights_kms_key_id": True,
            "master_user_secret_kms_key_id": True,
            "master_user_secret": True,
            "vpc_security_group_ids": True,
            "monitoring_role_arn": True,
            "enabled_cloudwatch_logs_exports": True,
            "endpoint": True,
            "status": True,
        },
        {
            "kms_key_id": {"references": ["aws_kms_key.rds.arn", "aws_kms_key.rds"]},
            "performance_insights_kms_key_id": {"references": ["aws_kms_key.rds.arn", "aws_kms_key.rds"]},
            "master_user_secret_kms_key_id": {"references": ["aws_kms_key.rds.arn", "aws_kms_key.rds"]},
            "vpc_security_group_ids": {"references": ["aws_security_group.rds.id", "aws_security_group.rds"]},
            "monitoring_role_arn": {"references": ["aws_iam_role.rds_monitoring.arn", "aws_iam_role.rds_monitoring"]},
            "parameter_group_name": {
                "references": ["aws_db_parameter_group.postgres18.name", "aws_db_parameter_group.postgres18"]
            },
            "db_subnet_group_name": {
                "references": ["aws_db_subnet_group.data.name", "aws_db_subnet_group.data"]
            },
            "tags": {"references": ["local.block4b_tags", "local.rds_identifier"]},
        },
    )
    add(
        "aws_secretsmanager_secret_rotation.rds_master",
        "aws_secretsmanager_secret_rotation",
        {"rotation_rules": [{"automatically_after_days": 30}]},
        {"id": True, "rotation_enabled": True, "secret_id": True, "external_secret_rotation_metadata": True},
        {"secret_id": {"references": ["aws_db_instance.main.master_user_secret[0].secret_arn", "aws_db_instance.main.master_user_secret[0]", "aws_db_instance.main.master_user_secret", "aws_db_instance.main"]}},
    )
    add(
        "aws_kms_key.secrets",
        "aws_kms_key",
        {
            "enable_key_rotation": True,
            "deletion_window_in_days": 30,
            "policy": json.dumps(secrets_key_policy(), sort_keys=True),
        },
        {"arn": True, "id": True, "key_id": True, "multi_region": True, "rotation_period_in_days": True},
        {"policy": {"references": ["local.secrets_key_policy"]}},
    )
    add(
        "aws_secretsmanager_secret.jwt_signing_key",
        "aws_secretsmanager_secret",
        {
            "name": JWT_SECRET_NAME,
            "description": "JWT signing key (JWT_SIGNING_KEY) for FleetSec API. Value loaded out of band; no version in Terraform.",
            "tags": _tags(JWT_SECRET_NAME),
        },
        {"arn": True, "id": True, "kms_key_id": True, "policy": True, "recovery_window_in_days": True, "tags_all": True},
        {"kms_key_id": {"references": ["aws_kms_key.secrets.arn", "aws_kms_key.secrets"]}},
    )
    add(
        "aws_secretsmanager_secret.auth_account_hmac_key",
        "aws_secretsmanager_secret",
        {
            "name": HMAC_SECRET_NAME,
            "description": "Account HMAC key (AUTH_ACCOUNT_HMAC_KEY) for FleetSec API. Value loaded out of band; no version in Terraform.",
            "tags": _tags(HMAC_SECRET_NAME),
        },
        {"arn": True, "id": True, "kms_key_id": True, "policy": True, "recovery_window_in_days": True, "tags_all": True},
        {"kms_key_id": {"references": ["aws_kms_key.secrets.arn", "aws_kms_key.secrets"]}},
    )
    add(
        "aws_secretsmanager_secret.fleetpay_api_key",
        "aws_secretsmanager_secret",
        {
            "name": FLEETPAY_SECRET_NAME,
            "description": "FleetPay API key (FLEETPAY_API_KEY) for FleetSec API. Value loaded out of band; no version in Terraform.",
            "tags": _tags(FLEETPAY_SECRET_NAME),
        },
        {"arn": True, "id": True, "kms_key_id": True, "policy": True, "recovery_window_in_days": True, "tags_all": True},
        {"kms_key_id": {"references": ["aws_kms_key.secrets.arn", "aws_kms_key.secrets"]}},
    )
    add(
        "aws_kms_key.ecr",
        "aws_kms_key",
        {
            "enable_key_rotation": True,
            "deletion_window_in_days": 30,
            "policy": json.dumps(ecr_key_policy(), sort_keys=True),
        },
        {"arn": True, "id": True, "key_id": True, "multi_region": True, "rotation_period_in_days": True},
        {"policy": {"references": ["local.ecr_key_policy"]}},
    )
    add(
        "aws_ecr_repository.api",
        "aws_ecr_repository",
        {
            "name": ECR_REPOSITORY,
            "image_tag_mutability": "IMMUTABLE",
            "force_delete": False,
            "image_scanning_configuration": [{"scan_on_push": True}],
            "tags": _tags(ECR_REPOSITORY),
        },
        {"arn": True, "id": True, "registry_id": True, "repository_url": True, "encryption_configuration": True},
        {"encryption_configuration": {"references": ["aws_kms_key.ecr.arn", "aws_kms_key.ecr"]}},
    )
    add(
        "aws_kms_key.dynamodb",
        "aws_kms_key",
        {
            "enable_key_rotation": True,
            "deletion_window_in_days": 30,
            "policy": json.dumps(dynamodb_key_policy(), sort_keys=True),
        },
        {"arn": True, "id": True, "key_id": True, "multi_region": True, "rotation_period_in_days": True},
        {"policy": {"references": ["local.dynamodb_key_policy"]}},
    )
    add(
        "aws_dynamodb_table.rate_limits",
        "aws_dynamodb_table",
        {
            "name": DYNAMODB_TABLE,
            "billing_mode": "PAY_PER_REQUEST",
            "hash_key": "pk",
            "attribute": [{"name": "pk", "type": "S"}],
            "deletion_protection_enabled": True,
            "point_in_time_recovery": [{"enabled": True}],
            "ttl": [{"attribute_name": "ttl", "enabled": True}],
            "tags": _tags(DYNAMODB_TABLE),
        },
        {"arn": True, "id": True, "server_side_encryption": True, "stream_arn": True, "table_class": True},
        {"server_side_encryption": {"references": ["aws_kms_key.dynamodb.arn", "aws_kms_key.dynamodb"]}},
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
        {"assume_role_policy": {"references": ["local.flow_logs_trust_policy"]}},
    )
    add(
        "aws_iam_role_policy.flow_logs",
        "aws_iam_role_policy",
        {"name": f"{ROLE}-policy", "policy": json.dumps(flow_logs_role_policy(), sort_keys=True)},
        {"role": True, "id": True, "name_prefix": True},
        {"role": {"references": ["aws_iam_role.flow_logs.id", "aws_iam_role.flow_logs"]}},
    )
    add(
        "aws_iam_role.cloudtrail_logs",
        "aws_iam_role",
        {
            "name": CLOUDTRAIL_ROLE,
            "assume_role_policy": json.dumps(cloudtrail_assume_role_policy(), sort_keys=True),
        },
        {"arn": True, "id": True, "managed_policy_arns": True, "inline_policy": True, "create_date": True},
        {"assume_role_policy": {"references": ["local.cloudtrail_logs_assume_role_policy"]}},
    )
    add(
        "aws_iam_role_policy.cloudtrail_logs",
        "aws_iam_role_policy",
        {
            "name": f"{CLOUDTRAIL_ROLE}-policy",
            "policy": json.dumps(cloudtrail_logs_role_policy(), sort_keys=True),
        },
        {"role": True, "id": True, "name_prefix": True},
        {"role": {"references": ["aws_iam_role.cloudtrail_logs.id", "aws_iam_role.cloudtrail_logs"]}},
    )
    add(
        "aws_vpc.main",
        "aws_vpc",
        {"cidr_block": "10.20.0.0/16", "enable_dns_support": True, "enable_dns_hostnames": True},
        {
            "arn": True,
            "id": True,
            "default_network_acl_id": True,
            "default_route_table_id": True,
            "default_security_group_id": True,
        },
    )
    add(
        "aws_internet_gateway.main",
        "aws_internet_gateway",
        {"tags": _tags(f"{PREFIX}-igw")},
        {"arn": True, "id": True, "vpc_id": True, "owner_id": True},
        {"vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]}},
    )
    for tier, azs, base_octet in [
        ("public", ["use1-az1", "use1-az4"], 0),
        ("app", ["use1-az1", "use1-az4"], 10),
        ("data", ["use1-az1", "use1-az4"], 20),
    ]:
        for idx, azi in enumerate(azs):
            add_indexed(
                f"aws_subnet.{tier}",
                "aws_subnet",
                idx,
                {
                    "cidr_block": f"10.20.{base_octet + idx}.0/24",
                    "availability_zone_id": azi,
                    "map_public_ip_on_launch": False,
                    "tags": _tags(f"{PREFIX}-{tier}-{idx}", tier),
                },
                {"arn": True, "id": True, "vpc_id": True, "availability_zone": True, "owner_id": True},
                {
                    "vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]},
                    "availability_zone_id": {"references": ["var.az_ids", "count.index"]},
                    "cidr_block": {"references": ["var.vpc_cidr", "count.index"]},
                    "tags": {"references": ["local.common_tags", "count.index"]},
                },
            )
    for tier in ("public", "app", "data"):
        add(
            f"aws_route_table.{tier}",
            "aws_route_table",
            {"tags": _tags(f"{PREFIX}-{tier}-rt", tier)},
            {"arn": True, "id": True, "vpc_id": True, "route": True, "owner_id": True},
            {"vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]}},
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
    for tier in ("public", "app", "data"):
        for idx in (0, 1):
            add_indexed(
                f"aws_route_table_association.{tier}",
                "aws_route_table_association",
                idx,
                {"gateway_id": None},
                {"id": True, "route_table_id": True, "subnet_id": True},
                {
                    "subnet_id": {"references": [f"aws_subnet.{tier}", "count.index"]},
                    "route_table_id": {
                        "references": [f"aws_route_table.{tier}.id", f"aws_route_table.{tier}"]
                    },
                },
            )
    add(
        "aws_default_security_group.default",
        "aws_default_security_group",
        {"tags": _tags(f"{PREFIX}-default-sg")},
        {"arn": True, "id": True, "vpc_id": True, "ingress": True, "egress": True, "name": True, "owner_id": True},
        {
            "tags": {"references": ["local.common_tags"]},
            "vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]},
        },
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
        "aws_security_group.endpoints",
        "aws_security_group",
        {
            "name": ENDPOINTS_SG,
            "description": f"{PREFIX} interface VPC endpoints, 443 only from the tasks security group",
            "tags": _tags(ENDPOINTS_SG),
        },
        {"arn": True, "id": True, "owner_id": True, "name_prefix": True, "vpc_id": True, "ingress": True, "egress": True},
        {
            "vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]},
        },
    )
    add(
        "aws_security_group.tasks",
        "aws_security_group",
        {
            "name": TASKS_SG,
            "description": f"{PREFIX} ECS tasks, egress only to VPC endpoints and gateway prefix lists",
            "tags": _tags(TASKS_SG),
        },
        {"arn": True, "id": True, "owner_id": True, "name_prefix": True, "vpc_id": True, "ingress": True, "egress": True},
        {
            "vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]},
        },
    )
    add(
        "aws_vpc_security_group_ingress_rule.endpoints_https_from_tasks",
        "aws_vpc_security_group_ingress_rule",
        {"from_port": 443, "to_port": 443, "ip_protocol": "tcp"},
        {"arn": True, "id": True, "security_group_rule_id": True, "security_group_id": True, "referenced_security_group_id": True},
        {
            "security_group_id": {"references": ["aws_security_group.endpoints.id", "aws_security_group.endpoints"]},
            "referenced_security_group_id": {"references": ["aws_security_group.tasks.id", "aws_security_group.tasks"]},
        },
    )
    add(
        "aws_vpc_security_group_egress_rule.tasks_to_endpoints_https",
        "aws_vpc_security_group_egress_rule",
        {"from_port": 443, "to_port": 443, "ip_protocol": "tcp"},
        {"arn": True, "id": True, "security_group_rule_id": True, "security_group_id": True, "referenced_security_group_id": True},
        {
            "security_group_id": {"references": ["aws_security_group.tasks.id", "aws_security_group.tasks"]},
            "referenced_security_group_id": {"references": ["aws_security_group.endpoints.id", "aws_security_group.endpoints"]},
        },
    )
    add(
        "aws_vpc_security_group_egress_rule.tasks_to_s3_gateway",
        "aws_vpc_security_group_egress_rule",
        {"from_port": 443, "to_port": 443, "ip_protocol": "tcp"},
        {"arn": True, "id": True, "security_group_rule_id": True, "security_group_id": True, "prefix_list_id": True},
        {
            "security_group_id": {"references": ["aws_security_group.tasks.id", "aws_security_group.tasks"]},
            "prefix_list_id": {"references": ["aws_vpc_endpoint.s3.prefix_list_id", "aws_vpc_endpoint.s3"]},
        },
    )
    add(
        "aws_vpc_security_group_egress_rule.tasks_to_dynamodb_gateway",
        "aws_vpc_security_group_egress_rule",
        {"from_port": 443, "to_port": 443, "ip_protocol": "tcp"},
        {"arn": True, "id": True, "security_group_rule_id": True, "security_group_id": True, "prefix_list_id": True},
        {
            "security_group_id": {"references": ["aws_security_group.tasks.id", "aws_security_group.tasks"]},
            "prefix_list_id": {"references": ["aws_vpc_endpoint.dynamodb.prefix_list_id", "aws_vpc_endpoint.dynamodb"]},
        },
    )
    for name, service in (
        ("ecr_api", "ecr.api"),
        ("ecr_dkr", "ecr.dkr"),
        ("logs", "logs"),
        ("secretsmanager", "secretsmanager"),
    ):
        add(
            f"aws_vpc_endpoint.{name}",
            "aws_vpc_endpoint",
            {
                "service_name": f"com.amazonaws.{REGION}.{service}",
                "vpc_endpoint_type": "Interface",
                "private_dns_enabled": True,
                "tags": _tags(f"{PREFIX}-{name.replace('_', '-')}"),
            },
            {
                "arn": True,
                "id": True,
                "security_group_ids": True,
                "subnet_ids": True,
                "prefix_list_id": True,
                "network_interface_ids": True,
                "dns_entry": True,
                "state": True,
            },
            {
                "security_group_ids": {"references": ["aws_security_group.endpoints.id", "aws_security_group.endpoints"]},
                "subnet_ids": {"references": ["aws_subnet.app"]},
                "vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]},
                "service_name": {"references": ["var.aws_region"]},
                "vpc_endpoint_type": {"constant_value": "Interface"},
                "private_dns_enabled": {"constant_value": True},
            },
        )
    for name, service in (("s3", "s3"), ("dynamodb", "dynamodb")):
        add(
            f"aws_vpc_endpoint.{name}",
            "aws_vpc_endpoint",
            {
                "service_name": f"com.amazonaws.{REGION}.{service}",
                "vpc_endpoint_type": "Gateway",
                "tags": _tags(f"{PREFIX}-{service}"),
            },
            {
                "arn": True,
                "id": True,
                "route_table_ids": True,
                "prefix_list_id": True,
                "cidr_blocks": True,
                "state": True,
            },
            {
                "route_table_ids": {"references": ["aws_route_table.app.id", "aws_route_table.app"]},
                "vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]},
                "service_name": {"references": ["var.aws_region"]},
                "vpc_endpoint_type": {"constant_value": "Gateway"},
            },
        )
    add(
        "aws_iam_role.ecs_execution",
        "aws_iam_role",
        {"name": ECS_EXECUTION_ROLE, "assume_role_policy": json.dumps(ecs_tasks_trust_policy(), sort_keys=True), "tags": _tags(ECS_EXECUTION_ROLE)},
        {"arn": True, "id": True, "managed_policy_arns": True, "inline_policy": True, "create_date": True},
        {"assume_role_policy": {"references": ["local.ecs_tasks_trust_policy"]}},
    )
    add(
        "aws_iam_role.ecs_task",
        "aws_iam_role",
        {"name": ECS_TASK_ROLE, "assume_role_policy": json.dumps(ecs_tasks_trust_policy(), sort_keys=True), "tags": _tags(ECS_TASK_ROLE)},
        {"arn": True, "id": True, "managed_policy_arns": True, "inline_policy": True, "create_date": True},
        {"assume_role_policy": {"references": ["local.ecs_tasks_trust_policy"]}},
    )
    add(
        "aws_iam_role_policy.ecs_execution_base",
        "aws_iam_role_policy",
        {"name": f"{ECS_EXECUTION_ROLE}-base", "policy": json.dumps(ecs_execution_base_policy(), sort_keys=True)},
        {"role": True, "id": True, "name_prefix": True},
        {
            "role": {"references": ["aws_iam_role.ecs_execution.id", "aws_iam_role.ecs_execution"]},
            "policy": {"references": ["local.ecs_execution_base_policy"]},
        },
    )
    add(
        "aws_iam_role_policy.ecs_execution_secrets",
        "aws_iam_role_policy",
        {"name": f"{ECS_EXECUTION_ROLE}-secrets"},
        {"role": True, "id": True, "name_prefix": True, "policy": True},
        {
            "role": {"references": ["aws_iam_role.ecs_execution.id", "aws_iam_role.ecs_execution"]},
            "policy": {
                "references": [
                    "aws_secretsmanager_secret.jwt_signing_key.arn",
                    "aws_secretsmanager_secret.auth_account_hmac_key.arn",
                    "aws_secretsmanager_secret.fleetpay_api_key.arn",
                    "aws_db_instance.main.master_user_secret[0].secret_arn",
                    "aws_kms_key.secrets.arn",
                    "aws_kms_key.rds.arn",
                    "local.secrets_endpoint",
                ]
            },
        },
    )
    add(
        "aws_iam_role_policy.ecs_task",
        "aws_iam_role_policy",
        {"name": f"{ECS_TASK_ROLE}-policy", "policy": json.dumps(ecs_task_role_policy(), sort_keys=True)},
        {"role": True, "id": True, "name_prefix": True},
        {
            "role": {"references": ["aws_iam_role.ecs_task.id", "aws_iam_role.ecs_task"]},
            "policy": {"references": ["local.ecs_task_role_policy"]},
        },
    )
    add(
        "aws_kms_key.ecs",
        "aws_kms_key",
        {
            "enable_key_rotation": True,
            "deletion_window_in_days": 30,
            "policy": json.dumps(ecs_key_policy(), sort_keys=True),
        },
        {"arn": True, "id": True, "key_id": True, "multi_region": True, "rotation_period_in_days": True},
        {"policy": {"references": ["local.ecs_key_policy"]}},
    )
    add(
        "aws_cloudwatch_log_group.ecs_app",
        "aws_cloudwatch_log_group",
        {"name": ECS_TASK_LOG_GROUP, "retention_in_days": 365, "tags": _tags(ECS_TASK_LOG_GROUP)},
        {"arn": True, "id": True, "kms_key_id": True, "deletion_protection_enabled": True, "log_group_class": True},
        {"kms_key_id": {"references": ["aws_kms_key.logs.arn", "aws_kms_key.logs"]}},
    )
    add(
        "aws_cloudwatch_log_group.ecs_exec",
        "aws_cloudwatch_log_group",
        {"name": ECS_EXEC_LOG_GROUP, "retention_in_days": 365, "tags": _tags(ECS_EXEC_LOG_GROUP)},
        {"arn": True, "id": True, "kms_key_id": True, "deletion_protection_enabled": True, "log_group_class": True},
        {"kms_key_id": {"references": ["aws_kms_key.logs.arn", "aws_kms_key.logs"]}},
    )
    add(
        "aws_ecs_cluster.main",
        "aws_ecs_cluster",
        {
            "name": ECS_CLUSTER,
            "setting": [{"name": "containerInsights", "value": "enabled"}],
            "configuration": [
                {
                    "execute_command_configuration": [
                        {
                            "logging": "OVERRIDE",
                            "log_configuration": [
                                {"cloud_watch_encryption_enabled": True, "cloud_watch_log_group_name": ECS_EXEC_LOG_GROUP}
                            ],
                        }
                    ],
                    "managed_storage_configuration": [{}],
                }
            ],
            "tags": _tags(ECS_CLUSTER),
        },
        {"arn": True, "id": True},
        {},
    )
    add(
        "aws_ecs_task_definition.app",
        "aws_ecs_task_definition",
        {
            "family": f"{PREFIX}-api",
            "requires_compatibilities": ["FARGATE"],
            "network_mode": "awsvpc",
            "cpu": "512",
            "memory": "1024",
            "runtime_platform": [{"operating_system_family": "LINUX", "cpu_architecture": "X86_64"}],
            "volume": [{"name": "app-data"}, {"name": "tmp"}],
            "tags": _tags(f"{PREFIX}-api"),
        },
        {
            "arn": True,
            "arn_without_revision": True,
            "id": True,
            "revision": True,
            "container_definitions": True,
            "execution_role_arn": True,
            "task_role_arn": True,
            "enable_fault_injection": True,
        },
        {
            "execution_role_arn": {"references": ["aws_iam_role.ecs_execution.arn", "aws_iam_role.ecs_execution"]},
            "task_role_arn": {"references": ["aws_iam_role.ecs_task.arn", "aws_iam_role.ecs_task"]},
            "container_definitions": {
                "references": [
                    "local.ecs_image_uri",
                    "local.dynamodb_table_name",
                    "aws_secretsmanager_secret.jwt_signing_key.arn",
                    "aws_secretsmanager_secret.auth_account_hmac_key.arn",
                    "aws_secretsmanager_secret.fleetpay_api_key.arn",
                    "aws_db_instance.main.master_user_secret[0].secret_arn",
                ]
            },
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
    add(
        "aws_acm_certificate.viewer",
        "aws_acm_certificate",
        {
            "domain_name": VIEWER_DOMAIN_NAME,
            "validation_method": "DNS",
            "subject_alternative_names": [],
            "tags": _tags(VIEWER_DOMAIN_NAME),
        },
        {
            "arn": True,
            "id": True,
            "domain_validation_options": [
                {
                    "resource_record_name": True,
                    "resource_record_type": True,
                    "resource_record_value": True,
                }
            ],
        },
        {"domain_name": {"references": ["var.viewer_domain_name"]}, "validation_method": {"constant_value": "DNS"}},
    )
    add(
        "aws_acm_certificate.origin",
        "aws_acm_certificate",
        {
            "domain_name": ORIGIN_DOMAIN_NAME,
            "validation_method": "DNS",
            "subject_alternative_names": [],
            "tags": _tags(ORIGIN_DOMAIN_NAME),
        },
        {
            "arn": True,
            "id": True,
            "domain_validation_options": [
                {
                    "resource_record_name": True,
                    "resource_record_type": True,
                    "resource_record_value": True,
                }
            ],
        },
        {"domain_name": {"references": ["var.origin_domain_name"]}, "validation_method": {"constant_value": "DNS"}},
    )
    for cert_name, record_name in (("viewer", "viewer_validation"), ("origin", "origin_validation")):
        add(
            f"aws_route53_record.{record_name}",
            "aws_route53_record",
            {"zone_id": HOSTED_ZONE_ID, "ttl": 300, "allow_overwrite": True},
            {"fqdn": True, "name": True, "records": True, "type": True, "id": True},
            {
                "zone_id": {"references": ["var.hosted_zone_id"]},
                "name": {
                    "references": [
                        f"aws_acm_certificate.{cert_name}.domain_validation_options",
                        f"aws_acm_certificate.{cert_name}",
                    ]
                },
                "type": {
                    "references": [
                        f"aws_acm_certificate.{cert_name}.domain_validation_options",
                        f"aws_acm_certificate.{cert_name}",
                    ]
                },
                "records": {
                    "references": [
                        f"aws_acm_certificate.{cert_name}.domain_validation_options",
                        f"aws_acm_certificate.{cert_name}",
                    ]
                },
                "ttl": {"constant_value": 300},
                "allow_overwrite": {"constant_value": True},
            },
        )
        add(
            f"aws_acm_certificate_validation.{cert_name}",
            "aws_acm_certificate_validation",
            {},
            {"certificate_arn": True, "validation_record_fqdns": True, "id": True},
            {
                "certificate_arn": {
                    "references": [f"aws_acm_certificate.{cert_name}.arn", f"aws_acm_certificate.{cert_name}"]
                },
                "validation_record_fqdns": {
                    "references": [
                        f"aws_route53_record.{record_name}.fqdn",
                        f"aws_route53_record.{record_name}",
                    ]
                },
            },
        )
    add(
        "aws_security_group.alb",
        "aws_security_group",
        {
            "name": ALB_SG,
            "description": f"{PREFIX} ALB, HTTPS 443 only from the CloudFront origin-facing prefix list",
            "tags": _tags(ALB_SG),
        },
        {
            "arn": True,
            "id": True,
            "owner_id": True,
            "name_prefix": True,
            "vpc_id": True,
            "ingress": True,
            "egress": True,
        },
        {
            "vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]},
        },
    )
    add(
        "aws_vpc_security_group_ingress_rule.alb_https_from_cloudfront",
        "aws_vpc_security_group_ingress_rule",
        {
            "from_port": 443,
            "to_port": 443,
            "ip_protocol": "tcp",
            "prefix_list_id": CLOUDFRONT_PREFIX_LIST_ID,
        },
        {
            "arn": True,
            "id": True,
            "security_group_rule_id": True,
            "security_group_id": True,
        },
        {
            "security_group_id": {"references": ["aws_security_group.alb.id", "aws_security_group.alb"]},
            "prefix_list_id": {"references": ["var.cloudfront_prefix_list_id"]},
        },
    )
    add(
        "aws_vpc_security_group_egress_rule.alb_to_tasks_http",
        "aws_vpc_security_group_egress_rule",
        {"from_port": 8080, "to_port": 8080, "ip_protocol": "tcp"},
        {
            "arn": True,
            "id": True,
            "security_group_rule_id": True,
            "security_group_id": True,
            "referenced_security_group_id": True,
        },
        {
            "security_group_id": {"references": ["aws_security_group.alb.id", "aws_security_group.alb"]},
            "referenced_security_group_id": {"references": ["aws_security_group.tasks.id", "aws_security_group.tasks"]},
        },
    )
    add(
        "aws_vpc_security_group_ingress_rule.tasks_http_from_alb",
        "aws_vpc_security_group_ingress_rule",
        {"from_port": 8080, "to_port": 8080, "ip_protocol": "tcp"},
        {
            "arn": True,
            "id": True,
            "security_group_rule_id": True,
            "security_group_id": True,
            "referenced_security_group_id": True,
        },
        {
            "security_group_id": {"references": ["aws_security_group.tasks.id", "aws_security_group.tasks"]},
            "referenced_security_group_id": {"references": ["aws_security_group.alb.id", "aws_security_group.alb"]},
        },
    )
    add(
        "aws_lb.main",
        "aws_lb",
        {
            "name": f"{PREFIX}-alb",
            "internal": True,
            "load_balancer_type": "application",
            "enable_deletion_protection": True,
            "drop_invalid_header_fields": True,
            "xff_header_processing_mode": "preserve",
            "tags": _tags(f"{PREFIX}-alb"),
        },
        {
            "arn": True,
            "arn_suffix": True,
            "dns_name": True,
            "id": True,
            "security_groups": True,
            "subnets": True,
            "vpc_id": True,
            "zone_id": True,
        },
        {
            "security_groups": {"references": ["aws_security_group.alb.id", "aws_security_group.alb"]},
            "subnets": {"references": ["aws_subnet.app"]},
            "internal": {"constant_value": True},
            "load_balancer_type": {"constant_value": "application"},
            "enable_deletion_protection": {"constant_value": True},
            "drop_invalid_header_fields": {"constant_value": True},
            "xff_header_processing_mode": {"constant_value": "preserve"},
        },
    )
    add(
        "aws_lb_target_group.app",
        "aws_lb_target_group",
        {
            "name": f"{PREFIX}-api",
            "port": 8080,
            "protocol": "HTTP",
            "target_type": "ip",
            "health_check": [
                {
                    "enabled": True,
                    "path": "/api/v1/health/ready",
                    "protocol": "HTTP",
                    "port": "traffic-port",
                    "matcher": "200",
                    "interval": 30,
                    "timeout": 5,
                    "healthy_threshold": 2,
                    "unhealthy_threshold": 2,
                }
            ],
            "tags": _tags(f"{PREFIX}-api"),
        },
        {"arn": True, "arn_suffix": True, "id": True, "vpc_id": True, "health_check": [{}]},
        {
            "vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]},
            "port": {"constant_value": 8080},
            "protocol": {"constant_value": "HTTP"},
            "target_type": {"constant_value": "ip"},
        },
    )
    add(
        "aws_lb_listener.https",
        "aws_lb_listener",
        {
            "port": 443,
            "protocol": "HTTPS",
            "ssl_policy": "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09",
        },
        {
            "arn": True,
            "id": True,
            "load_balancer_arn": True,
            "certificate_arn": True,
            "default_action": [{"order": True, "target_group_arn": True}],
        },
        {
            "load_balancer_arn": {"references": ["aws_lb.main.arn", "aws_lb.main"]},
            "certificate_arn": {
                "references": [
                    "aws_acm_certificate_validation.origin.certificate_arn",
                    "aws_acm_certificate_validation.origin",
                ]
            },
            "default_action": [
                {
                    "target_group_arn": {"references": ["aws_lb_target_group.app.arn", "aws_lb_target_group.app"]},
                    "type": {"constant_value": "forward"},
                }
            ],
            "port": {"constant_value": 443},
            "protocol": {"constant_value": "HTTPS"},
            "ssl_policy": {"constant_value": "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"},
        },
    )
    add(
        "aws_ecs_service.app",
        "aws_ecs_service",
        {
            "name": f"{PREFIX}-api",
            "desired_count": 1,
            "launch_type": "FARGATE",
            "platform_version": "LATEST",
            "enable_execute_command": False,
            "deployment_maximum_percent": 100,
            "deployment_minimum_healthy_percent": 0,
            "health_check_grace_period_seconds": 60,
            "tags": _tags(f"{PREFIX}-api"),
        },
        {
            "arn": True,
            "id": True,
            "cluster": True,
            "task_definition": True,
            "network_configuration": [{"security_groups": True, "subnets": True}],
            "load_balancer": [{"target_group_arn": True}],
            "deployment_configuration": True,
        },
        {
            "cluster": {"references": ["aws_ecs_cluster.main.id", "aws_ecs_cluster.main"]},
            "task_definition": {"references": ["aws_ecs_task_definition.app.arn", "aws_ecs_task_definition.app"]},
            "network_configuration": [
                {
                    "security_groups": {"references": ["aws_security_group.tasks.id", "aws_security_group.tasks"]},
                    "subnets": {"references": ["aws_subnet.app"]},
                    "assign_public_ip": {"constant_value": False},
                }
            ],
            "load_balancer": [
                {
                    "target_group_arn": {"references": ["aws_lb_target_group.app.arn", "aws_lb_target_group.app"]},
                    "container_name": {"constant_value": "app"},
                    "container_port": {"constant_value": 8080},
                }
            ],
            "launch_type": {"constant_value": "FARGATE"},
            "platform_version": {"constant_value": "LATEST"},
            "desired_count": {"constant_value": 1},
            "enable_execute_command": {"constant_value": False},
            "deployment_maximum_percent": {"constant_value": 100},
            "deployment_minimum_healthy_percent": {"constant_value": 0},
            "health_check_grace_period_seconds": {"constant_value": 60},
        },
    )
    return changes, configs


def build_plan(variant: str = "positive") -> dict[str, Any]:
    changes, configs = base_resources()

    def find(rel: str) -> dict[str, Any]:
        target = f"module.security_baseline.{rel}"
        for change in changes:
            if change["address"] == target:
                return change
        raise KeyError(rel)

    def find_config(rel: str) -> dict[str, Any]:
        return configs[rel]

    def remove(rel: str) -> None:
        target = f"module.security_baseline.{rel}"
        changes[:] = [change for change in changes if change["address"] != target]
        configs.pop(rel, None)

    def add_sg(
        rel: str,
        name: str,
        after: dict[str, Any] | None = None,
        expressions: dict[str, Any] | None = None,
    ) -> None:
        body = {"name": name, "description": f"{name} fixture security group"}
        if after:
            body.update(after)
        changes.append(
            _change(
                rel,
                "aws_security_group",
                body,
                {"arn": True, "id": True, "owner_id": True, "name_prefix": True, "vpc_id": True, "ingress": [], "egress": []},
            )
        )
        config: dict[str, Any] = {"vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]}}
        if expressions:
            config.update(expressions)
        configs[rel] = _config(rel, "aws_security_group", config)

    def add_vpc_rule(
        rel: str,
        rtype: str,
        sg_rel: str,
        referenced_rel: str,
        *,
        from_port: int = 443,
        to_port: int = 443,
    ) -> None:
        changes.append(
            _change(
                rel,
                rtype,
                {"from_port": from_port, "to_port": to_port, "ip_protocol": "tcp"},
                {
                    "arn": True,
                    "id": True,
                    "security_group_rule_id": True,
                },
            )
        )
        configs[rel] = _config(
            rel,
            rtype,
            {
                "security_group_id": {
                    "references": [f"{sg_rel}.id", sg_rel]
                },
                "referenced_security_group_id": {
                    "references": [f"{referenced_rel}.id", referenced_rel]
                },
            },
        )

    if variant == "positive":
        pass
    elif variant == "positive-exception-order":
        bucket = find("aws_s3_bucket_policy.logs")
        policy = json.loads(bucket["change"]["after"]["policy"])
        for statement in policy["Statement"]:
            if statement["Sid"] == "DenyInsecureTransport":
                statement["Resource"] = list(reversed(statement["Resource"]))
        bucket["change"]["after"]["policy"] = json.dumps(policy, sort_keys=True)
        role_policy = find("aws_iam_role_policy.flow_logs")
        document = json.loads(role_policy["change"]["after"]["policy"])
        for statement in document["Statement"]:
            if statement["Sid"] == "AllowLogStreamWrites":
                statement["Resource"] = list(reversed(statement["Resource"]))
        role_policy["change"]["after"]["policy"] = json.dumps(document, sort_keys=True)
    elif variant == "positive-not-elements":
        changes.append(
            _change(
                "aws_iam_policy.extra",
                "aws_iam_policy",
                {
                    "name": "extra",
                    "policy": json.dumps(
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Sid": "DenyNotActionAllowed",
                                    "Effect": "Deny",
                                    "NotAction": "s3:DeleteBucket",
                                    "Resource": BUCKET_ARN,
                                },
                                {
                                    "Sid": "DenyNotResourceAllowed",
                                    "Effect": "Deny",
                                    "Action": "s3:GetObject",
                                    "NotResource": BUCKET_ARN,
                                },
                            ],
                        },
                        sort_keys=True,
                    ),
                },
                {"arn": True, "id": True},
            )
        )
        configs["aws_iam_policy.extra"] = _config("aws_iam_policy.extra", "aws_iam_policy")
        changes.append(
            _change(
                "aws_iam_policy.single_statement",
                "aws_iam_policy",
                {
                    "name": "single",
                    "policy": json.dumps(
                        {
                            "Version": "2012-10-17",
                            "Statement": {
                                "Sid": "ObjectStatementAllowed",
                                "Effect": "Deny",
                                "Action": "s3:GetObject",
                                "Resource": BUCKET_ARN,
                            },
                        },
                        sort_keys=True,
                    ),
                },
                {"arn": True, "id": True},
            )
        )
        configs["aws_iam_policy.single_statement"] = _config(
            "aws_iam_policy.single_statement", "aws_iam_policy"
        )
        bucket = find("aws_s3_bucket_policy.logs")
        policy = json.loads(bucket["change"]["after"]["policy"])
        policy["Statement"].append(
            {
                "Sid": "DenyNotPrincipalBucketAllowed",
                "Effect": "Deny",
                "NotPrincipal": {"AWS": ROOT_ARN},
                "Action": "s3:GetObject",
                "Resource": BUCKET_ARN,
            }
        )
        bucket["change"]["after"]["policy"] = json.dumps(policy, sort_keys=True)
    elif variant in (
        "cloudfront-prefix-ingress-rule-allowed",
        "cloudfront-prefix-egress-rule-non-cloudfront-allowed",
    ):
        pass
    elif variant == "cloudfront-prefix-inline-allowed":
        remove("aws_vpc_security_group_ingress_rule.alb_https_from_cloudfront")
        remove("aws_vpc_security_group_egress_rule.alb_to_tasks_http")
        sg = find("aws_security_group.alb")
        sg["change"]["after"]["ingress"] = [
            {
                "from_port": 443,
                "to_port": 443,
                "protocol": "tcp",
                "cidr_blocks": [],
                "ipv6_cidr_blocks": [],
                "security_groups": [],
                "prefix_list_ids": [CLOUDFRONT_PREFIX_LIST_ID],
                "self": False,
            }
        ]
        sg["change"]["after_unknown"].pop("ingress", None)
        find_config("aws_security_group.alb")["expressions"]["ingress"] = [
            {
                "from_port": {"constant_value": 443},
                "to_port": {"constant_value": 443},
                "protocol": {"constant_value": "tcp"},
                "prefix_list_ids": {"references": ["var.cloudfront_prefix_list_id"]},
            }
        ]
    elif variant == "cloudfront-prefix-sg-rule-allowed":
        remove("aws_vpc_security_group_ingress_rule.alb_https_from_cloudfront")
        changes.append(
            _change(
                "aws_security_group_rule.alb_https_from_cloudfront",
                "aws_security_group_rule",
                {
                    "type": "ingress",
                    "from_port": 443,
                    "to_port": 443,
                    "protocol": "tcp",
                    "prefix_list_ids": [CLOUDFRONT_PREFIX_LIST_ID],
                },
                {"arn": True, "id": True, "security_group_id": True, "source_security_group_id": True},
            )
        )
        configs["aws_security_group_rule.alb_https_from_cloudfront"] = _config(
            "aws_security_group_rule.alb_https_from_cloudfront",
            "aws_security_group_rule",
            {
                "security_group_id": {"references": ["aws_security_group.alb.id", "aws_security_group.alb"]},
                "prefix_list_ids": {"references": ["var.cloudfront_prefix_list_id"]},
                "type": {"constant_value": "ingress"},
                "from_port": {"constant_value": 443},
                "to_port": {"constant_value": 443},
                "protocol": {"constant_value": "tcp"},
            },
        )
    elif variant == "cloudfront-prefix-inline-misuse":
        add_sg(
            "aws_security_group.unsafe_inline_cloudfront",
            "unsafe-inline-cloudfront",
            {
                "ingress": [
                    {
                        "from_port": 443,
                        "to_port": 443,
                        "protocol": "tcp",
                        "cidr_blocks": [],
                        "ipv6_cidr_blocks": [],
                        "security_groups": [],
                        "prefix_list_ids": [CLOUDFRONT_PREFIX_LIST_ID],
                        "self": False,
                    }
                ],
                "egress": [],
            },
            {
                "ingress": [
                    {
                        "from_port": {"constant_value": 443},
                        "to_port": {"constant_value": 443},
                        "protocol": {"constant_value": "tcp"},
                        "prefix_list_ids": {"references": ["var.cloudfront_prefix_list_id"]},
                    }
                ]
            },
        )
    elif variant == "cloudfront-prefix-sg-rule-misuse":
        changes.append(
            _change(
                "aws_security_group_rule.unsafe_cloudfront",
                "aws_security_group_rule",
                {
                    "type": "ingress",
                    "from_port": 443,
                    "to_port": 443,
                    "protocol": "tcp",
                    "security_group_id": "sg-0123456789abcdef0",
                    "prefix_list_ids": [CLOUDFRONT_PREFIX_LIST_ID],
                },
                {"arn": True, "id": True},
            )
        )
        configs["aws_security_group_rule.unsafe_cloudfront"] = _config(
            "aws_security_group_rule.unsafe_cloudfront",
            "aws_security_group_rule",
            {
                "security_group_id": {"references": ["aws_security_group.tasks.id", "aws_security_group.tasks"]},
                "prefix_list_ids": {"references": ["var.cloudfront_prefix_list_id"]},
                "type": {"constant_value": "ingress"},
                "from_port": {"constant_value": 443},
                "to_port": {"constant_value": 443},
                "protocol": {"constant_value": "tcp"},
            },
        )
    elif variant == "cloudfront-prefix-ingress-rule-misuse":
        rule = find("aws_vpc_security_group_ingress_rule.alb_https_from_cloudfront")
        rule["change"]["after"]["from_port"] = 8443
        rule["change"]["after"]["to_port"] = 8443
        cfg = find_config("aws_vpc_security_group_ingress_rule.alb_https_from_cloudfront")
        cfg["expressions"]["from_port"] = {"constant_value": 8443}
        cfg["expressions"]["to_port"] = {"constant_value": 8443}
    elif variant == "cloudfront-prefix-egress-rule-misuse":
        changes.append(
            _change(
                "aws_vpc_security_group_egress_rule.alb_to_cloudfront",
                "aws_vpc_security_group_egress_rule",
                {
                    "from_port": 443,
                    "to_port": 443,
                    "ip_protocol": "tcp",
                    "prefix_list_id": CLOUDFRONT_PREFIX_LIST_ID,
                },
                {"arn": True, "id": True},
            )
        )
        configs["aws_vpc_security_group_egress_rule.alb_to_cloudfront"] = _config(
            "aws_vpc_security_group_egress_rule.alb_to_cloudfront",
            "aws_vpc_security_group_egress_rule",
            {
                "security_group_id": {"references": ["aws_security_group.alb.id", "aws_security_group.alb"]},
                "prefix_list_id": {"references": ["var.cloudfront_prefix_list_id"]},
                "from_port": {"constant_value": 443},
                "to_port": {"constant_value": 443},
                "ip_protocol": {"constant_value": "tcp"},
            },
        )
    elif variant in ("port-22-literal", "port-variable"):
        changes.append(
            _change(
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
            )
        )
        configs["aws_security_group.unsafe"] = _config(
            "aws_security_group.unsafe",
            "aws_security_group",
            {"ingress": [{"from_port": {"references": ["var.ssh_port"]}, "to_port": {"references": ["var.ssh_port"]}}]},
        )
    elif variant == "sg-open-ipv6":
        changes.append(
            _change(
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
        configs["aws_security_group.unsafe_ipv6"] = _config("aws_security_group.unsafe_ipv6", "aws_security_group")
    elif variant == "default-sg-rules":
        change = find("aws_default_security_group.default")
        change["change"]["after"]["ingress"] = [
            {
                "from_port": 443,
                "to_port": 443,
                "protocol": "tcp",
                "security_groups": [],
                "self": True,
                "prefix_list_ids": [],
                "cidr_blocks": [],
                "ipv6_cidr_blocks": [],
            }
        ]
        change["change"]["after_unknown"].pop("ingress", None)
        find_config("aws_default_security_group.default")["expressions"]["ingress"] = [
            {"from_port": {"constant_value": 443}}
        ]
    elif variant == "nacl-data-rules":
        change = find("aws_network_acl.data")
        change["change"]["after"]["ingress"] = [
            {
                "rule_no": 100,
                "action": "allow",
                "protocol": "tcp",
                "from_port": 5432,
                "to_port": 5432,
                "cidr_block": "10.20.10.0/24",
            }
        ]
        change["change"]["after_unknown"].pop("ingress", None)
        find_config("aws_network_acl.data")["expressions"]["ingress"] = [{"rule_no": {"constant_value": 100}}]
    elif variant == "wildcard-action":
        changes.append(
            _change(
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
                    ),
                },
                {"arn": True, "id": True},
            )
        )
        configs["aws_iam_policy.extra"] = _config("aws_iam_policy.extra", "aws_iam_policy")
    elif variant == "wildcard-resource":
        changes.append(
            _change(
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
                    ),
                },
                {"arn": True, "id": True},
            )
        )
        configs["aws_iam_policy.extra"] = _config("aws_iam_policy.extra", "aws_iam_policy")
    elif variant == "administrator-access":
        changes.append(
            _change(
                "aws_iam_role_policy_attachment.admin",
                "aws_iam_role_policy_attachment",
                {"policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess", "role": ROLE},
                {"id": True},
            )
        )
        configs["aws_iam_role_policy_attachment.admin"] = _config(
            "aws_iam_role_policy_attachment.admin", "aws_iam_role_policy_attachment"
        )
    elif variant == "key-policy-wildcard-principal":
        change = find("aws_kms_key.s3")
        policy = json.loads(change["change"]["after"]["policy"])
        policy["Statement"][0]["Principal"] = {"AWS": "*"}
        change["change"]["after"]["policy"] = json.dumps(policy, sort_keys=True)
    elif variant == "key-policy-wildcard-action":
        change = find("aws_kms_key.s3")
        policy = json.loads(change["change"]["after"]["policy"])
        policy["Statement"].append(
            {
                "Sid": "BroadKeyAction",
                "Effect": "Allow",
                "Principal": {"AWS": ROOT_ARN},
                "Action": "kms:Create*",
                "Resource": "*",
            }
        )
        change["change"]["after"]["policy"] = json.dumps(policy, sort_keys=True)
    elif variant == "key-policy-missing-describe":
        change = find("aws_kms_key.s3")
        change["change"]["after"]["policy"] = json.dumps(s3_key_policy(include_describe=False), sort_keys=True)
    elif variant == "unknown-security-value":
        changes.append(
            _change(
                "aws_security_group.unknown",
                "aws_security_group",
                {"name": "unknown", "ingress": [], "egress": []},
                {"id": True, "ingress": True, "egress": True, "vpc_id": True},
            )
        )
        configs["aws_security_group.unknown"] = _config("aws_security_group.unknown", "aws_security_group")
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
        changes.append(
            _change(
                "aws_route.app_internet",
                "aws_route",
                {"destination_cidr_block": "0.0.0.0/0"},
                {"gateway_id": True, "route_table_id": True, "id": True},
            )
        )
        configs["aws_route.app_internet"] = _config(
            "aws_route.app_internet",
            "aws_route",
            {
                "route_table_id": {"references": ["aws_route_table.app.id", "aws_route_table.app"]},
                "gateway_id": {"references": ["aws_internet_gateway.main.id", "aws_internet_gateway.main"]},
                "destination_cidr_block": {"constant_value": "0.0.0.0/0"},
            },
        )
    elif variant == "subnet-app-public-table":
        config = find_config("aws_route_table_association.app")
        config["expressions"]["route_table_id"] = {
            "references": ["aws_route_table.public.id", "aws_route_table.public"]
        }
    elif variant == "association-cross-index":
        config = find_config("aws_route_table_association.app")
        config["expressions"]["subnet_id"] = {
            "references": ["aws_subnet.app[1].id", "aws_subnet.app[1]", "aws_subnet.app"]
        }
    elif variant == "route-block-app":
        config = find_config("aws_route_table.app")
        config["expressions"]["route"] = [
            {
                "destination_cidr_block": {"constant_value": "0.0.0.0/0"},
                "gateway_id": {"references": ["aws_internet_gateway.main.id", "aws_internet_gateway.main"]},
            }
        ]
    elif variant == "route-aws-route-data":
        changes.append(
            _change(
                "aws_route.data_internet",
                "aws_route",
                {"destination_cidr_block": "0.0.0.0/0"},
                {"gateway_id": True, "route_table_id": True, "id": True},
            )
        )
        configs["aws_route.data_internet"] = _config(
            "aws_route.data_internet",
            "aws_route",
            {
                "route_table_id": {"references": ["aws_route_table.data.id", "aws_route_table.data"]},
                "gateway_id": {"references": ["aws_internet_gateway.main.id", "aws_internet_gateway.main"]},
                "destination_cidr_block": {"constant_value": "0.0.0.0/0"},
            },
        )
    elif variant == "route-nat-app":
        changes.append(
            _change(
                "aws_nat_gateway.main",
                "aws_nat_gateway",
                {"tags": _tags(f"{PREFIX}-nat")},
                {"id": True, "network_interface_id": True, "private_ip": True, "public_ip": True},
            )
        )
        configs["aws_nat_gateway.main"] = _config("aws_nat_gateway.main", "aws_nat_gateway")
        changes.append(
            _change(
                "aws_route.app_nat",
                "aws_route",
                {"destination_cidr_block": "0.0.0.0/0"},
                {"nat_gateway_id": True, "route_table_id": True, "id": True},
            )
        )
        configs["aws_route.app_nat"] = _config(
            "aws_route.app_nat",
            "aws_route",
            {
                "route_table_id": {"references": ["aws_route_table.app.id", "aws_route_table.app"]},
                "nat_gateway_id": {"references": ["aws_nat_gateway.main.id", "aws_nat_gateway.main"]},
                "destination_cidr_block": {"constant_value": "0.0.0.0/0"},
            },
        )
    elif variant == "subnet-data-missing-association":
        changes[:] = [
            change
            for change in changes
            if change["address"] != "module.security_baseline.aws_route_table_association.data[1]"
        ]
    elif variant == "data-nacl-missing":
        remove("aws_network_acl.data")
    elif variant == "data-nacl-missing-subnet":
        config = find_config("aws_network_acl.data")
        config["expressions"]["subnet_ids"] = {
            "references": ["aws_subnet.data[0].id", "aws_subnet.data[0]", "aws_subnet.data"]
        }
    elif variant == "data-subnet-other-nacl":
        changes.append(
            _change(
                "aws_network_acl.other",
                "aws_network_acl",
                {"tags": _tags(f"{PREFIX}-other-nacl")},
                {"arn": True, "id": True, "vpc_id": True, "subnet_ids": True},
            )
        )
        configs["aws_network_acl.other"] = _config(
            "aws_network_acl.other",
            "aws_network_acl",
            {"vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]}},
        )
        changes.append(
            _change(
                "aws_network_acl_association.extra",
                "aws_network_acl_association",
                {"network_acl_id": None, "subnet_id": None},
                {"id": True, "network_acl_id": True, "subnet_id": True},
            )
        )
        configs["aws_network_acl_association.extra"] = _config(
            "aws_network_acl_association.extra",
            "aws_network_acl_association",
            {
                "network_acl_id": {"references": ["aws_network_acl.other.id", "aws_network_acl.other"]},
                "subnet_id": {"references": ["aws_subnet.data[0].id", "aws_subnet.data[0]", "aws_subnet.data"]},
            },
        )
    elif variant == "vpc-without-default-sg":
        remove("aws_default_security_group.default")
    elif variant == "second-bucket-missing-control":
        extra_bucket = f"{PREFIX}-extra"
        extra_bucket_arn = f"arn:aws:s3:::{extra_bucket}"
        changes.append(
            _change(
                "aws_s3_bucket.extra",
                "aws_s3_bucket",
                {"bucket": extra_bucket, "object_lock_enabled": True, "force_destroy": False, "tags": _tags(extra_bucket)},
                {"arn": True, "id": True},
            )
        )
        configs["aws_s3_bucket.extra"] = _config(
            "aws_s3_bucket.extra", "aws_s3_bucket", {"bucket": {"constant_value": extra_bucket}}
        )
        changes.append(
            _change(
                "aws_s3_bucket_public_access_block.extra",
                "aws_s3_bucket_public_access_block",
                {
                    "block_public_acls": True,
                    "block_public_policy": True,
                    "ignore_public_acls": True,
                    "restrict_public_buckets": True,
                },
                {"bucket": True, "id": True},
            )
        )
        configs["aws_s3_bucket_public_access_block.extra"] = _config(
            "aws_s3_bucket_public_access_block.extra",
            "aws_s3_bucket_public_access_block",
            {"bucket": {"references": ["aws_s3_bucket.extra.id", "aws_s3_bucket.extra"]}},
        )
        changes.append(
            _change(
                "aws_s3_bucket_server_side_encryption_configuration.extra",
                "aws_s3_bucket_server_side_encryption_configuration",
                {
                    "rule": [
                        {
                            "bucket_key_enabled": False,
                            "apply_server_side_encryption_by_default": [
                                {
                                    "sse_algorithm": "aws:kms",
                                    "kms_master_key_id": "arn:aws:kms:us-east-1:111122223333:key/11111111-1111-1111-1111-111111111111",
                                }
                            ],
                        }
                    ]
                },
                {"bucket": True, "id": True},
            )
        )
        configs["aws_s3_bucket_server_side_encryption_configuration.extra"] = _config(
            "aws_s3_bucket_server_side_encryption_configuration.extra",
            "aws_s3_bucket_server_side_encryption_configuration",
            {
                "bucket": {"references": ["aws_s3_bucket.extra.id", "aws_s3_bucket.extra"]},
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
        changes.append(
            _change(
                "aws_s3_bucket_lifecycle_configuration.extra",
                "aws_s3_bucket_lifecycle_configuration",
                {
                    "rule": [
                        {
                            "id": "glacier-after-180-days",
                            "status": "Enabled",
                            "transition": [{"days": 180, "storage_class": "GLACIER"}],
                            "filter": [{}],
                        }
                    ]
                },
                {"bucket": True, "id": True},
            )
        )
        configs["aws_s3_bucket_lifecycle_configuration.extra"] = _config(
            "aws_s3_bucket_lifecycle_configuration.extra",
            "aws_s3_bucket_lifecycle_configuration",
            {"bucket": {"references": ["aws_s3_bucket.extra.id", "aws_s3_bucket.extra"]}},
        )
        changes.append(
            _change(
                "aws_s3_bucket_object_lock_configuration.extra",
                "aws_s3_bucket_object_lock_configuration",
                {"rule": [{"default_retention": [{"mode": "COMPLIANCE", "days": 365}]}]},
                {"bucket": True, "id": True},
            )
        )
        configs["aws_s3_bucket_object_lock_configuration.extra"] = _config(
            "aws_s3_bucket_object_lock_configuration.extra",
            "aws_s3_bucket_object_lock_configuration",
            {"bucket": {"references": ["aws_s3_bucket.extra.id", "aws_s3_bucket.extra"]}},
        )
        changes.append(
            _change(
                "aws_s3_bucket_policy.extra",
                "aws_s3_bucket_policy",
                {
                    "policy": json.dumps(
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Sid": "DenyInsecureTransportExtra",
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:GetObject",
                                    "Resource": extra_bucket_arn,
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ],
                        },
                        sort_keys=True,
                    )
                },
                {"bucket": True, "id": True},
            )
        )
        configs["aws_s3_bucket_policy.extra"] = _config(
            "aws_s3_bucket_policy.extra",
            "aws_s3_bucket_policy",
            {"bucket": {"references": ["aws_s3_bucket.extra.id", "aws_s3_bucket.extra"]}},
        )
    elif variant == "cloudtrail-missing":
        remove("aws_cloudtrail.main")
    elif variant == "cloudtrail-multi-region-false":
        change = find("aws_cloudtrail.main")
        change["change"]["after"]["is_multi_region_trail"] = False
    elif variant == "exception-condition-other-account":
        change = find("aws_s3_bucket_policy.logs")
        policy = json.loads(change["change"]["after"]["policy"])
        for statement in policy["Statement"]:
            if statement["Sid"] == "AWSLogDeliveryWrite":
                statement["Condition"]["StringEquals"]["aws:SourceAccount"] = "999999999999"
        change["change"]["after"]["policy"] = json.dumps(policy, sort_keys=True)
    elif variant == "plan-non-create-action":
        change = find("aws_iam_account_password_policy.main")
        change["change"]["actions"] = ["update"]
    elif variant == "tls-deny-missing":
        change = find("aws_s3_bucket_policy.logs")
        policy = json.loads(change["change"]["after"]["policy"])
        policy["Statement"] = [statement for statement in policy["Statement"] if statement["Sid"] != "DenyInsecureTransport"]
        change["change"]["after"]["policy"] = json.dumps(policy, sort_keys=True)
    elif variant == "flow-logs-missing":
        remove("aws_flow_log.s3")
    elif variant == "s3-sse-missing":
        remove("aws_s3_bucket_server_side_encryption_configuration.logs")
    elif variant == "s3-object-lock-missing":
        remove("aws_s3_bucket_object_lock_configuration.logs")
    elif variant == "s3-lifecycle-missing":
        remove("aws_s3_bucket_lifecycle_configuration.logs")
    elif variant == "s3-bucket-missing":
        remove("aws_s3_bucket.logs")
        remove("aws_s3_bucket.forensic")
    elif variant == "policy-unparseable":
        changes.append(
            _change(
                "aws_iam_policy.extra",
                "aws_iam_policy",
                {"name": "extra", "policy": "{not-json"},
                {"arn": True, "id": True},
            )
        )
        configs["aws_iam_policy.extra"] = _config("aws_iam_policy.extra", "aws_iam_policy")
    elif variant == "wildcard-principal":
        changes.append(
            _change(
                "aws_iam_policy.extra",
                "aws_iam_policy",
                {
                    "name": "extra",
                    "policy": json.dumps(
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Sid": "WildcardPrincipal",
                                    "Effect": "Allow",
                                    "Principal": "*",
                                    "Action": ["s3:GetObject"],
                                    "Resource": BUCKET_ARN,
                                }
                            ],
                        },
                        sort_keys=True,
                    ),
                },
                {"arn": True, "id": True},
            )
        )
        configs["aws_iam_policy.extra"] = _config("aws_iam_policy.extra", "aws_iam_policy")
    elif variant == "arn-condition-mismatch":
        changes.append(
            _change(
                "aws_iam_policy.extra",
                "aws_iam_policy",
                {
                    "name": "extra",
                    "policy": json.dumps(
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Sid": "ConditionArnOtherRegion",
                                    "Effect": "Allow",
                                    "Principal": {"Service": "cloudtrail.amazonaws.com"},
                                    "Action": ["s3:GetObject"],
                                    "Resource": BUCKET_ARN,
                                    "Condition": {
                                        "StringEquals": {
                                            "aws:SourceArn": "arn:aws:cloudtrail:us-west-2:111122223333:trail/other"
                                        }
                                    },
                                }
                            ],
                        },
                        sort_keys=True,
                    ),
                },
                {"arn": True, "id": True},
            )
        )
        configs["aws_iam_policy.extra"] = _config("aws_iam_policy.extra", "aws_iam_policy")
    elif variant == "arn-wildcard-not-allowed":
        changes.append(
            _change(
                "aws_iam_policy.extra",
                "aws_iam_policy",
                {
                    "name": "extra",
                    "policy": json.dumps(
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Sid": "ConditionArnWildcard",
                                    "Effect": "Allow",
                                    "Principal": {"Service": "cloudtrail.amazonaws.com"},
                                    "Action": ["s3:GetObject"],
                                    "Resource": BUCKET_ARN,
                                    "Condition": {
                                        "ArnLike": {
                                            "aws:SourceArn": "arn:aws:s3:::fleetsec-staging-logs/*"
                                        }
                                    },
                                }
                            ],
                        },
                        sort_keys=True,
                    ),
                },
                {"arn": True, "id": True},
            )
        )
        configs["aws_iam_policy.extra"] = _config("aws_iam_policy.extra", "aws_iam_policy")
    elif variant == "flow-logs-trust-policy":
        change = find("aws_iam_role.flow_logs")
        policy = json.loads(change["change"]["after"]["assume_role_policy"])
        policy["Statement"][0]["Condition"].pop("StringEquals", None)
        change["change"]["after"]["assume_role_policy"] = json.dumps(policy, sort_keys=True)
    elif variant == "default-sg-duplicate":
        changes.append(
            _change(
                "aws_default_security_group.duplicate",
                "aws_default_security_group",
                {"tags": _tags(f"{PREFIX}-duplicate-default-sg")},
                {"id": True},
            )
        )
        configs["aws_default_security_group.duplicate"] = _config(
            "aws_default_security_group.duplicate",
            "aws_default_security_group",
            {"vpc_id": {"references": ["aws_vpc.main.id", "aws_vpc.main"]}},
        )
    elif variant == "relation-unresolved":
        changes.append(
            _change(
                "aws_iam_policy.orphan",
                "aws_iam_policy",
                {"name": "orphan"},
                {"arn": True, "id": True},
            )
        )
    elif variant == "subnet-tier-coverage":
        for change in changes:
            if change["address"] == f"module.security_baseline.aws_subnet.data[1]":
                change["change"]["after"]["availability_zone_id"] = "use1-az1"
    elif variant == "logs-pattern-iam-policy":
        changes.append(
            _change(
                "aws_iam_policy.extra",
                "aws_iam_policy",
                {
                    "name": "extra",
                    "policy": json.dumps(
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Sid": "LogsPatternOutsideDelivery",
                                    "Effect": "Allow",
                                    "Action": "s3:GetObject",
                                    "Resource": BUCKET_ARN,
                                    "Condition": {
                                        "StringEquals": {"aws:SourceAccount": ACCOUNT},
                                        "ArnLike": {"aws:SourceArn": LOGS_SERVICE_ARN},
                                    },
                                }
                            ],
                        },
                        sort_keys=True,
                    ),
                },
                {"arn": True, "id": True},
            )
        )
        configs["aws_iam_policy.extra"] = _config("aws_iam_policy.extra", "aws_iam_policy")
    elif variant == "logs-pattern-other-principal":
        change = find("aws_kms_key.s3")
        policy = json.loads(change["change"]["after"]["policy"])
        for statement in policy["Statement"]:
            if statement["Sid"] == "AllowVendedLogsDeliveryToS3":
                statement["Principal"] = {"Service": "cloudtrail.amazonaws.com"}
        change["change"]["after"]["policy"] = json.dumps(policy, sort_keys=True)
    elif variant == "flow-logs-trust-other-principal":
        change = find("aws_iam_role.flow_logs")
        policy = json.loads(change["change"]["after"]["assume_role_policy"])
        policy["Statement"][0]["Principal"] = {"Service": "ec2.amazonaws.com"}
        change["change"]["after"]["assume_role_policy"] = json.dumps(policy, sort_keys=True)
    elif variant == "delivery-source-account-extra":
        change = find("aws_kms_key.s3")
        policy = json.loads(change["change"]["after"]["policy"])
        for statement in policy["Statement"]:
            if statement["Sid"] == "AllowVendedLogsDeliveryToS3":
                statement["Condition"]["StringEquals"]["aws:SourceAccount"] = [ACCOUNT, "999999999999"]
        change["change"]["after"]["policy"] = json.dumps(policy, sort_keys=True)
    elif variant == "delivery-extra-condition":
        change = find("aws_kms_key.s3")
        policy = json.loads(change["change"]["after"]["policy"])
        for statement in policy["Statement"]:
            if statement["Sid"] == "AllowVendedLogsDeliveryToS3":
                statement["Condition"]["Bool"] = {"aws:SecureTransport": "true"}
        change["change"]["after"]["policy"] = json.dumps(policy, sort_keys=True)
    elif variant == "delivery-invalid-action":
        change = find("aws_kms_key.s3")
        policy = json.loads(change["change"]["after"]["policy"])
        for statement in policy["Statement"]:
            if statement["Sid"] == "AllowVendedLogsDeliveryToS3":
                statement["Action"].append("kms:ScheduleKeyDeletion")
        change["change"]["after"]["policy"] = json.dumps(policy, sort_keys=True)
    elif variant == "delivery-key-policy-resource":
        change = find("aws_kms_key.s3")
        policy = json.loads(change["change"]["after"]["policy"])
        for statement in policy["Statement"]:
            if statement["Sid"] == "AllowVendedLogsDeliveryToS3":
                statement["Resource"] = "arn:aws:kms:us-east-1:111122223333:key/11111111-1111-1111-1111-111111111111"
        change["change"]["after"]["policy"] = json.dumps(policy, sort_keys=True)
    elif variant == "bucket-acl-extra-condition":
        change = find("aws_s3_bucket_policy.logs")
        policy = json.loads(change["change"]["after"]["policy"])
        for statement in policy["Statement"]:
            if statement["Sid"] == "AWSLogDeliveryAclCheck":
                statement["Condition"]["Bool"] = {"aws:SecureTransport": "true"}
        change["change"]["after"]["policy"] = json.dumps(policy, sort_keys=True)
    elif variant == "not-action-allow":
        changes.append(
            _change(
                "aws_iam_policy.extra",
                "aws_iam_policy",
                {
                    "name": "extra",
                    "policy": json.dumps(
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Sid": "AllowNotAction",
                                    "Effect": "Allow",
                                    "NotAction": "s3:DeleteBucket",
                                    "Resource": BUCKET_ARN,
                                }
                            ],
                        },
                        sort_keys=True,
                    ),
                },
                {"arn": True, "id": True},
            )
        )
        configs["aws_iam_policy.extra"] = _config("aws_iam_policy.extra", "aws_iam_policy")
    elif variant == "not-resource-allow":
        changes.append(
            _change(
                "aws_iam_policy.extra",
                "aws_iam_policy",
                {
                    "name": "extra",
                    "policy": json.dumps(
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Sid": "AllowNotResource",
                                    "Effect": "Allow",
                                    "Action": "s3:GetObject",
                                    "NotResource": BUCKET_ARN,
                                }
                            ],
                        },
                        sort_keys=True,
                    ),
                },
                {"arn": True, "id": True},
            )
        )
        configs["aws_iam_policy.extra"] = _config("aws_iam_policy.extra", "aws_iam_policy")
    elif variant == "not-principal-allow":
        change = find("aws_s3_bucket_policy.logs")
        policy = json.loads(change["change"]["after"]["policy"])
        policy["Statement"].append(
            {
                "Sid": "AllowNotPrincipal",
                "Effect": "Allow",
                "NotPrincipal": {"AWS": ROOT_ARN},
                "Action": "s3:GetObject",
                "Resource": BUCKET_ARN,
            }
        )
        change["change"]["after"]["policy"] = json.dumps(policy, sort_keys=True)
    elif variant == "mutually-exclusive-action":
        changes.append(
            _change(
                "aws_iam_policy.extra",
                "aws_iam_policy",
                {
                    "name": "extra",
                    "policy": json.dumps(
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Sid": "ConflictAction",
                                    "Effect": "Deny",
                                    "Action": "s3:GetObject",
                                    "NotAction": "s3:PutObject",
                                    "Resource": BUCKET_ARN,
                                }
                            ],
                        },
                        sort_keys=True,
                    ),
                },
                {"arn": True, "id": True},
            )
        )
        configs["aws_iam_policy.extra"] = _config("aws_iam_policy.extra", "aws_iam_policy")
    elif variant == "mutually-exclusive-resource":
        changes.append(
            _change(
                "aws_iam_policy.extra",
                "aws_iam_policy",
                {
                    "name": "extra",
                    "policy": json.dumps(
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Sid": "ConflictResource",
                                    "Effect": "Allow",
                                    "Action": "s3:GetObject",
                                    "Resource": BUCKET_ARN,
                                    "NotResource": f"{BUCKET_ARN}/*",
                                }
                            ],
                        },
                        sort_keys=True,
                    ),
                },
                {"arn": True, "id": True},
            )
        )
        configs["aws_iam_policy.extra"] = _config("aws_iam_policy.extra", "aws_iam_policy")
    elif variant == "mutually-exclusive-principal":
        change = find("aws_s3_bucket_policy.logs")
        policy = json.loads(change["change"]["after"]["policy"])
        policy["Statement"].append(
            {
                "Sid": "ConflictPrincipal",
                "Effect": "Deny",
                "Principal": {"AWS": ROOT_ARN},
                "NotPrincipal": {"AWS": ROOT_ARN},
                "Action": "s3:GetObject",
                "Resource": BUCKET_ARN,
            }
        )
        change["change"]["after"]["policy"] = json.dumps(policy, sort_keys=True)
    elif variant == "not-principal-deny-identity":
        changes.append(
            _change(
                "aws_iam_policy.extra",
                "aws_iam_policy",
                {
                    "name": "extra",
                    "policy": json.dumps(
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Sid": "DenyNotPrincipalIdentity",
                                    "Effect": "Deny",
                                    "NotPrincipal": {"AWS": ROOT_ARN},
                                    "Action": "s3:GetObject",
                                    "Resource": BUCKET_ARN,
                                }
                            ],
                        },
                        sort_keys=True,
                    ),
                },
                {"arn": True, "id": True},
            )
        )
        configs["aws_iam_policy.extra"] = _config("aws_iam_policy.extra", "aws_iam_policy")
    elif variant == "not-principal-deny-trust":
        change = find("aws_iam_role.flow_logs")
        policy = json.loads(change["change"]["after"]["assume_role_policy"])
        policy["Statement"].append(
            {
                "Sid": "DenyNotPrincipalTrust",
                "Effect": "Deny",
                "NotPrincipal": {"AWS": ROOT_ARN},
                "Action": "sts:AssumeRole",
            }
        )
        change["change"]["after"]["assume_role_policy"] = json.dumps(policy, sort_keys=True)
    elif variant == "not-principal-deny-key-policy":
        change = find("aws_kms_key.s3")
        policy = json.loads(change["change"]["after"]["policy"])
        policy["Statement"].append(
            {
                "Sid": "DenyNotPrincipalKey",
                "Effect": "Deny",
                "NotPrincipal": {"AWS": ROOT_ARN},
                "Action": "kms:Decrypt",
                "Resource": "*",
            }
        )
        change["change"]["after"]["policy"] = json.dumps(policy, sort_keys=True)
    elif variant == "statement-non-object-element":
        changes.append(
            _change(
                "aws_iam_policy.extra",
                "aws_iam_policy",
                {
                    "name": "extra",
                    "policy": json.dumps(
                        {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Sid": "ValidStatement",
                                    "Effect": "Allow",
                                    "Action": "s3:GetObject",
                                    "Resource": BUCKET_ARN,
                                },
                                "not-an-object",
                            ],
                        },
                        sort_keys=True,
                    ),
                },
                {"arn": True, "id": True},
            )
        )
        configs["aws_iam_policy.extra"] = _config("aws_iam_policy.extra", "aws_iam_policy")
    elif variant == "statement-empty-list":
        changes.append(
            _change(
                "aws_iam_policy.extra",
                "aws_iam_policy",
                {"name": "extra", "policy": json.dumps({"Version": "2012-10-17", "Statement": []}, sort_keys=True)},
                {"arn": True, "id": True},
            )
        )
        configs["aws_iam_policy.extra"] = _config("aws_iam_policy.extra", "aws_iam_policy")
    elif variant == "statement-not-object":
        changes.append(
            _change(
                "aws_iam_policy.extra",
                "aws_iam_policy",
                {"name": "extra", "policy": json.dumps({"Version": "2012-10-17", "Statement": "not-an-object"}, sort_keys=True)},
                {"arn": True, "id": True},
            )
        )
        configs["aws_iam_policy.extra"] = _config("aws_iam_policy.extra", "aws_iam_policy")
    elif variant == "sg-rule-cidr":
        rule = find("aws_vpc_security_group_egress_rule.tasks_to_endpoints_https")
        rule["change"]["after"]["cidr_ipv4"] = "10.20.0.0/16"
        rule["change"]["after_unknown"].pop("referenced_security_group_id", None)
        cfg = find_config("aws_vpc_security_group_egress_rule.tasks_to_endpoints_https")
        cfg["expressions"].pop("referenced_security_group_id", None)
        cfg["expressions"]["cidr_ipv4"] = {"constant_value": "10.20.0.0/16"}
    elif variant == "sg-rule-target-not-sg":
        rule = find("aws_vpc_security_group_egress_rule.tasks_to_endpoints_https")
        rule["change"]["after"]["referenced_security_group_id"] = "vpce-0123456789abcdef0"
        rule["change"]["after_unknown"].pop("referenced_security_group_id", None)
        cfg = find_config("aws_vpc_security_group_egress_rule.tasks_to_endpoints_https")
        cfg["expressions"]["referenced_security_group_id"] = {
            "references": ["aws_vpc_endpoint.s3.id", "aws_vpc_endpoint.s3"]
        }
    elif variant == "sg-rule-prefix-list-not-approved":
        rule = find("aws_vpc_security_group_egress_rule.tasks_to_s3_gateway")
        rule["change"]["after"]["prefix_list_id"] = "pl-0123456789abcdef0"
        rule["change"]["after_unknown"].pop("prefix_list_id", None)
        cfg = find_config("aws_vpc_security_group_egress_rule.tasks_to_s3_gateway")
        cfg["expressions"]["prefix_list_id"] = {
            "references": ["aws_vpc_endpoint.ecr_api.prefix_list_id", "aws_vpc_endpoint.ecr_api"]
        }
    elif variant == "nat-gateway":
        changes.append(
            _change(
                "aws_nat_gateway.main",
                "aws_nat_gateway",
                {"allocation_id": "eipalloc-0123456789abcdef0", "subnet_id": "subnet-0123456789abcdef0"},
                {"id": True},
            )
        )
        configs["aws_nat_gateway.main"] = _config("aws_nat_gateway.main", "aws_nat_gateway")
    elif variant == "gateway-endpoint-public-route-table":
        cfg = find_config("aws_vpc_endpoint.s3")
        cfg["expressions"]["route_table_ids"] = {
            "references": ["aws_route_table.public.id", "aws_route_table.public"]
        }
    elif variant == "rds-sg-with-rules":
        sg = find("aws_security_group.rds")
        sg["change"]["after"]["ingress"] = [
            {
                "from_port": 5432,
                "to_port": 5432,
                "protocol": "tcp",
                "security_groups": [],
                "self": True,
                "prefix_list_ids": [],
                "cidr_blocks": [],
                "ipv6_cidr_blocks": [],
            }
        ]
    elif variant in (
        "ecs-trust-other-principal",
        "ecs-trust-other-account",
        "ecs-trust-other-action",
        "ecs-trust-other-arn",
    ):
        role = find("aws_iam_role.ecs_execution")
        document = json.loads(role["change"]["after"]["assume_role_policy"])
        statement = document["Statement"][0]
        if variant == "ecs-trust-other-principal":
            statement["Principal"] = {"Service": "ec2.amazonaws.com"}
        elif variant == "ecs-trust-other-account":
            statement["Condition"]["StringEquals"]["aws:SourceAccount"] = "999988887777"
        elif variant == "ecs-trust-other-action":
            statement["Action"] = "sts:AssumeRoleWithWebIdentity"
        else:
            statement["Condition"]["ArnLike"]["aws:SourceArn"] = (
                f"arn:aws:ecs:{REGION}:{ACCOUNT}:cluster/{PREFIX}-cluster"
            )
        role["change"]["after"]["assume_role_policy"] = json.dumps(document, sort_keys=True)
    elif variant == "service-trust-missing-source-account":
        change = find("aws_iam_role.rds_monitoring")
        policy = json.loads(change["change"]["after"]["assume_role_policy"])
        policy["Statement"][0]["Condition"].pop("StringEquals", None)
        change["change"]["after"]["assume_role_policy"] = json.dumps(policy, sort_keys=True)
    elif variant == "sg-rule-inline-cidr":
        changes.append(
            _change(
                "aws_security_group.unsafe_inline_cidr",
                "aws_security_group",
                {
                    "name": "unsafe-inline-cidr",
                    "ingress": [
                        {
                            "from_port": 443,
                            "to_port": 443,
                            "protocol": "tcp",
                            "cidr_blocks": ["10.20.0.0/24"],
                            "ipv6_cidr_blocks": [],
                            "security_groups": [],
                            "prefix_list_ids": [],
                            "self": False,
                        }
                    ],
                    "egress": [],
                },
                {"id": True, "arn": True, "vpc_id": True},
            )
        )
        configs["aws_security_group.unsafe_inline_cidr"] = _config(
            "aws_security_group.unsafe_inline_cidr",
            "aws_security_group",
            {"ingress": [{"cidr_blocks": {"constant_value": ["10.20.0.0/24"]}}]},
        )
    elif variant == "sg-rule-inline-target-not-sg":
        changes.append(
            _change(
                "aws_security_group.unsafe_inline_target",
                "aws_security_group",
                {
                    "name": "unsafe-inline-target",
                    "ingress": [
                        {
                            "from_port": 443,
                            "to_port": 443,
                            "protocol": "tcp",
                            "cidr_blocks": [],
                            "ipv6_cidr_blocks": [],
                            "security_groups": ["vpce-0123456789abcdef0"],
                            "prefix_list_ids": [],
                            "self": False,
                        }
                    ],
                    "egress": [],
                },
                {"id": True, "arn": True, "vpc_id": True},
            )
        )
        configs["aws_security_group.unsafe_inline_target"] = _config(
            "aws_security_group.unsafe_inline_target",
            "aws_security_group",
            {
                "ingress": [
                    {
                        "security_groups": {
                            "references": ["aws_vpc_endpoint.s3.id", "aws_vpc_endpoint.s3"]
                        }
                    }
                ]
            },
        )
    elif variant == "sg-rule-inline-prefix-list-not-approved":
        changes.append(
            _change(
                "aws_security_group.unsafe_inline_prefix",
                "aws_security_group",
                {
                    "name": "unsafe-inline-prefix",
                    "ingress": [],
                    "egress": [
                        {
                            "from_port": 443,
                            "to_port": 443,
                            "protocol": "tcp",
                            "cidr_blocks": [],
                            "ipv6_cidr_blocks": [],
                            "security_groups": [],
                            "prefix_list_ids": ["pl-0123456789abcdef0"],
                            "self": False,
                        }
                    ],
                },
                {"id": True, "arn": True, "vpc_id": True},
            )
        )
        configs["aws_security_group.unsafe_inline_prefix"] = _config(
            "aws_security_group.unsafe_inline_prefix",
            "aws_security_group",
            {
                "egress": [
                    {
                        "prefix_list_ids": {
                            "references": [
                                "aws_vpc_endpoint.ecr_api.prefix_list_id",
                                "aws_vpc_endpoint.ecr_api",
                            ]
                        }
                    }
                ]
            },
        )
    elif variant in (
        "sg-rule-resource-cidr",
        "sg-rule-resource-target-not-sg",
        "sg-rule-resource-prefix-list-not-approved",
    ):
        after = {
            "type": "egress",
            "from_port": 443,
            "to_port": 443,
            "protocol": "tcp",
            "cidr_blocks": [],
            "ipv6_cidr_blocks": [],
            "security_group_id": "sg-0123456789abcdef0",
            "source_security_group_id": None,
            "prefix_list_ids": [],
            "self": False,
        }
        expressions = {
            "security_group_id": {"references": ["aws_security_group.tasks.id", "aws_security_group.tasks"]},
        }
        if variant == "sg-rule-resource-cidr":
            after["cidr_blocks"] = ["10.20.0.0/24"]
            expressions["cidr_blocks"] = {"constant_value": ["10.20.0.0/24"]}
        elif variant == "sg-rule-resource-target-not-sg":
            after["source_security_group_id"] = "vpce-0123456789abcdef0"
            expressions["source_security_group_id"] = {
                "references": ["aws_vpc_endpoint.s3.id", "aws_vpc_endpoint.s3"]
            }
        else:
            after["prefix_list_ids"] = ["pl-0123456789abcdef0"]
            expressions["prefix_list_ids"] = {
                "references": [
                    "aws_vpc_endpoint.ecr_api.prefix_list_id",
                    "aws_vpc_endpoint.ecr_api",
                ]
            }
        changes.append(
            _change(
                "aws_security_group_rule.unsafe",
                "aws_security_group_rule",
                after,
                {"id": True, "arn": True},
            )
        )
        configs["aws_security_group_rule.unsafe"] = _config(
            "aws_security_group_rule.unsafe",
            "aws_security_group_rule",
            expressions,
        )
    elif variant in (
        "sg-rule-ingress-cidr",
        "sg-rule-ingress-target-not-sg",
        "sg-rule-ingress-prefix-list-not-approved",
    ):
        after = {
            "from_port": 443,
            "to_port": 443,
            "ip_protocol": "tcp",
            "security_group_id": "sg-0123456789abcdef0",
        }
        expressions = {
            "security_group_id": {"references": ["aws_security_group.tasks.id", "aws_security_group.tasks"]},
        }
        if variant == "sg-rule-ingress-cidr":
            after["cidr_ipv4"] = "10.20.0.0/24"
            expressions["cidr_ipv4"] = {"constant_value": "10.20.0.0/24"}
        elif variant == "sg-rule-ingress-target-not-sg":
            after["referenced_security_group_id"] = "vpce-0123456789abcdef0"
            expressions["referenced_security_group_id"] = {
                "references": ["aws_vpc_endpoint.s3.id", "aws_vpc_endpoint.s3"]
            }
        else:
            after["prefix_list_id"] = "pl-0123456789abcdef0"
            expressions["prefix_list_id"] = {
                "references": [
                    "aws_vpc_endpoint.ecr_api.prefix_list_id",
                    "aws_vpc_endpoint.ecr_api",
                ]
            }
        changes.append(
            _change(
                "aws_vpc_security_group_ingress_rule.unsafe",
                "aws_vpc_security_group_ingress_rule",
                after,
                {"id": True, "arn": True, "security_group_rule_id": True},
            )
        )
        configs["aws_vpc_security_group_ingress_rule.unsafe"] = _config(
            "aws_vpc_security_group_ingress_rule.unsafe",
            "aws_vpc_security_group_ingress_rule",
            expressions,
        )
    elif variant == "sg-separate-rules-only-pass":
        add_sg("aws_security_group.separate_only", "separate-only-fixture")
        add_vpc_rule(
            "aws_vpc_security_group_egress_rule.separate_only_to_tasks",
            "aws_vpc_security_group_egress_rule",
            "aws_security_group.separate_only",
            "aws_security_group.tasks",
        )
    elif variant == "sg-no-rules-pass":
        add_sg("aws_security_group.no_rules", "no-rules-fixture")
    elif variant == "sg-inline-empty-other-sg-pass":
        add_sg(
            "aws_security_group.inline_other",
            "inline-other-fixture",
            {"ingress": [], "egress": []},
            {
                "ingress": {"constant_value": []},
                "egress": {"constant_value": []},
            },
        )
    elif variant == "sg-separate-rule-inline-ingress-empty":
        add_sg(
            "aws_security_group.inline_ingress_empty",
            "inline-ingress-empty-fixture",
            {"ingress": [], "egress": []},
            {"ingress": {"constant_value": []}},
        )
        add_vpc_rule(
            "aws_vpc_security_group_egress_rule.inline_ingress_empty_to_tasks",
            "aws_vpc_security_group_egress_rule",
            "aws_security_group.inline_ingress_empty",
            "aws_security_group.tasks",
        )
    elif variant == "sg-separate-rule-inline-egress-empty":
        add_sg(
            "aws_security_group.inline_egress_empty",
            "inline-egress-empty-fixture",
            {"ingress": [], "egress": []},
            {"egress": {"constant_value": []}},
        )
        add_vpc_rule(
            "aws_vpc_security_group_ingress_rule.inline_egress_empty_from_tasks",
            "aws_vpc_security_group_ingress_rule",
            "aws_security_group.inline_egress_empty",
            "aws_security_group.tasks",
        )
    elif variant == "sg-separate-rule-inline-ingress-populated":
        add_sg(
            "aws_security_group.inline_ingress_populated",
            "inline-ingress-populated-fixture",
            {
                "ingress": [
                    {
                        "from_port": 8080,
                        "to_port": 8080,
                        "protocol": "tcp",
                        "cidr_blocks": [],
                        "ipv6_cidr_blocks": [],
                        "security_groups": ["sg-0123456789abcdef0"],
                        "prefix_list_ids": [],
                        "self": False,
                    }
                ],
                "egress": [],
            },
            {
                "ingress": [
                    {
                        "from_port": {"constant_value": 8080},
                        "to_port": {"constant_value": 8080},
                        "protocol": {"constant_value": "tcp"},
                        "security_groups": {
                            "references": ["aws_security_group.tasks.id", "aws_security_group.tasks"]
                        },
                    }
                ]
            },
        )
        add_vpc_rule(
            "aws_vpc_security_group_egress_rule.inline_ingress_populated_to_tasks",
            "aws_vpc_security_group_egress_rule",
            "aws_security_group.inline_ingress_populated",
            "aws_security_group.tasks",
        )
    elif variant == "sg-separate-rule-inline-egress-populated":
        add_sg(
            "aws_security_group.inline_egress_populated",
            "inline-egress-populated-fixture",
            {
                "ingress": [],
                "egress": [
                    {
                        "from_port": 443,
                        "to_port": 443,
                        "protocol": "tcp",
                        "cidr_blocks": [],
                        "ipv6_cidr_blocks": [],
                        "security_groups": ["sg-0123456789abcdef0"],
                        "prefix_list_ids": [],
                        "self": False,
                    }
                ],
            },
            {
                "egress": [
                    {
                        "from_port": {"constant_value": 443},
                        "to_port": {"constant_value": 443},
                        "protocol": {"constant_value": "tcp"},
                        "security_groups": {
                            "references": ["aws_security_group.alb.id", "aws_security_group.alb"]
                        },
                    }
                ]
            },
        )
        add_vpc_rule(
            "aws_vpc_security_group_ingress_rule.inline_egress_populated_from_tasks",
            "aws_vpc_security_group_ingress_rule",
            "aws_security_group.inline_egress_populated",
            "aws_security_group.tasks",
        )
    elif variant == "sg-rule-resource-inline-empty":
        add_sg(
            "aws_security_group.rule_resource_inline_empty",
            "rule-resource-inline-empty-fixture",
            {"ingress": [], "egress": []},
            {"ingress": {"constant_value": []}},
        )
        changes.append(
            _change(
                "aws_security_group_rule.rule_resource_inline_empty_self",
                "aws_security_group_rule",
                {
                    "type": "ingress",
                    "from_port": 443,
                    "to_port": 443,
                    "protocol": "tcp",
                    "cidr_blocks": [],
                    "ipv6_cidr_blocks": [],
                    "prefix_list_ids": [],
                    "self": True,
                },
                {"arn": True, "id": True},
            )
        )
        configs["aws_security_group_rule.rule_resource_inline_empty_self"] = _config(
            "aws_security_group_rule.rule_resource_inline_empty_self",
            "aws_security_group_rule",
            {
                "security_group_id": {
                    "references": [
                        "aws_security_group.rule_resource_inline_empty.id",
                        "aws_security_group.rule_resource_inline_empty",
                    ]
                },
                "type": {"constant_value": "ingress"},
                "from_port": {"constant_value": 443},
                "to_port": {"constant_value": 443},
                "protocol": {"constant_value": "tcp"},
                "self": {"constant_value": True},
            },
        )
    else:
        raise KeyError(f"unknown gate fixture variant: {variant}")

    return {
        "format_version": "1.2",
        "terraform_version": "1.17.3",
        "variables": {
            "account_id": {"value": ACCOUNT},
            "aws_region": {"value": REGION},
            "az_ids": {"value": ["use1-az1", "use1-az4"]},
            "flow_log_retention_days": {"value": 365},
            "name_prefix": {"value": PREFIX},
            "object_lock_retention_days": {"value": 365},
            "hosted_zone_id": {"value": HOSTED_ZONE_ID},
            "viewer_domain_name": {"value": VIEWER_DOMAIN_NAME},
            "origin_domain_name": {"value": ORIGIN_DOMAIN_NAME},
            "cloudfront_prefix_list_id": {"value": CLOUDFRONT_PREFIX_LIST_ID},
        },
        "resource_changes": changes,
        "configuration": {
            "root_module": {"module_calls": {"security_baseline": {"module": {"resources": list(configs.values())}}}}
        },
    }
