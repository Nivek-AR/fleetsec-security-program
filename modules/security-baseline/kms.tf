locals {
  kms_service_actions = [
    "kms:Encrypt",
    "kms:Decrypt",
    "kms:ReEncryptFrom",
    "kms:ReEncryptTo",
    "kms:GenerateDataKey",
    "kms:GenerateDataKeyWithoutPlaintext",
    "kms:DescribeKey",
  ]

  s3_key_policy_statements = [
    {
      Sid       = "KeyAdministration"
      Effect    = "Allow"
      Principal = { AWS = local.account_root_arn }
      Action    = "kms:*"
      Resource  = "*"
    },
    {
      # AWS CloudTrail User Guide - Configure AWS KMS key policies for CloudTrail
      # (Granting encrypt permissions for trails: kms:GenerateDataKey* + aws:SourceArn + EncryptionContext).
      Sid       = "AllowCloudTrailEncryptLogs"
      Effect    = "Allow"
      Principal = { Service = "cloudtrail.amazonaws.com" }
      Action = [
        "kms:GenerateDataKey",
        "kms:GenerateDataKeyWithoutPlaintext",
      ]
      Resource = "*"
      Condition = {
        StringEquals = {
          "aws:SourceArn" = local.trail_arn
        }
        StringLike = {
          "kms:EncryptionContext:aws:cloudtrail:arn" = local.cloudtrail_context
        }
      }
    },
    {
      # AWS CloudTrail User Guide - Granting decrypt permissions for trails.
      Sid       = "AllowCloudTrailDecryptLogs"
      Effect    = "Allow"
      Principal = { Service = "cloudtrail.amazonaws.com" }
      Action    = ["kms:Decrypt"]
      Resource  = "*"
      Condition = {
        StringEquals = {
          "aws:SourceArn" = local.trail_arn
        }
        StringLike = {
          "kms:EncryptionContext:aws:cloudtrail:arn" = local.cloudtrail_context
        }
      }
    },
    {
      # AWS CloudTrail User Guide - Enable CloudTrail to describe KMS key properties
      # (Principal cloudtrail.amazonaws.com, kms:DescribeKey and aws:SourceArn of
      # the trail). AWS KMS Developer Guide - Key policies: in a key policy the
      # value of Resource is "*", which means this KMS key, so no concrete key ARN
      # is substituted.
      Sid       = "AllowCloudTrailDescribeKey"
      Effect    = "Allow"
      Principal = { Service = "cloudtrail.amazonaws.com" }
      Action    = "kms:DescribeKey"
      Resource  = "*"
      Condition = {
        StringEquals = {
          "aws:SourceArn" = local.trail_arn
        }
      }
    },
    {
      # Amazon CloudWatch Logs User Guide - Logs sent to Amazon S3, "Amazon S3 bucket
      # server-side encryption": vended log delivery key policy for SSE-KMS buckets.
      Sid       = "AllowVendedLogsDeliveryToS3"
      Effect    = "Allow"
      Principal = { Service = "delivery.logs.amazonaws.com" }
      Action    = local.kms_service_actions
      Resource  = "*"
      Condition = {
        StringEquals = {
          "aws:SourceAccount" = var.account_id
        }
        ArnLike = {
          "aws:SourceArn" = local.logs_service_arn
        }
      }
    },
    {
      # AWS Config Developer Guide - Permissions for the KMS Key for the AWS Config Delivery
      # Channel (service-linked role delivery uses the config.amazonaws.com service principal
      # with kms:Decrypt and kms:GenerateDataKey, restricted by aws:SourceAccount).
      Sid       = "AllowAwsConfigDelivery"
      Effect    = "Allow"
      Principal = { Service = "config.amazonaws.com" }
      Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
      Resource  = "*"
      Condition = {
        StringEquals = {
          "aws:SourceAccount" = var.account_id
        }
      }
    },
  ]

  s3_key_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.s3_key_policy_statements
  })

  logs_key_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "KeyAdministration"
        Effect    = "Allow"
        Principal = { AWS = local.account_root_arn }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        # Amazon CloudWatch Logs User Guide - Encrypt log data in CloudWatch Logs using AWS KMS
        # (Condition: kms:EncryptionContext:aws:logs:arn restricted to the Flow Logs log group).
        Sid       = "AllowCloudWatchLogsService"
        Effect    = "Allow"
        Principal = { Service = local.logs_endpoint }
        Action    = local.kms_service_actions
        Resource  = "*"
        Condition = {
          ArnEquals = {
            "kms:EncryptionContext:aws:logs:arn" = local.flow_log_group_arn
          }
        }
      },
      {
        # Amazon CloudWatch Logs User Guide - Set permissions on the calling IAM principal:
        # the Flow Logs role that calls PutLogEvents needs KMS use via logs.<region>.amazonaws.com.
        Sid       = "AllowFlowLogsRole"
        Effect    = "Allow"
        Principal = { AWS = local.flow_logs_role_arn }
        Action    = local.kms_service_actions
        Resource  = "*"
        Condition = {
          StringEquals = {
            "kms:ViaService" = local.logs_endpoint
          }
          ArnEquals = {
            "kms:EncryptionContext:aws:logs:arn" = local.flow_log_group_arn
          }
        }
      },
      {
        # Amazon CloudWatch Logs User Guide - Encrypt log data in CloudWatch Logs using AWS KMS
        # (Condition: kms:EncryptionContext:aws:logs:arn restricted to the RDS PostgreSQL log group).
        Sid       = "AllowCloudWatchLogsRds"
        Effect    = "Allow"
        Principal = { Service = local.logs_endpoint }
        Action    = local.kms_service_actions
        Resource  = "*"
        Condition = {
          ArnEquals = {
            "kms:EncryptionContext:aws:logs:arn" = local.rds_log_group_arn
          }
        }
      },
      {
        # One statement per log group with the exact encryption context of the ECS task log group.
        Sid       = "AllowCloudWatchLogsEcsApp"
        Effect    = "Allow"
        Principal = { Service = local.logs_endpoint }
        Action    = local.kms_service_actions
        Resource  = "*"
        Condition = {
          ArnEquals = {
            "kms:EncryptionContext:aws:logs:arn" = local.ecs_task_log_group_arn
          }
        }
      },
      {
        # One statement per log group with the exact encryption context of the ECS Exec log group.
        Sid       = "AllowCloudWatchLogsEcsExec"
        Effect    = "Allow"
        Principal = { Service = local.logs_endpoint }
        Action    = local.kms_service_actions
        Resource  = "*"
        Condition = {
          ArnEquals = {
            "kms:EncryptionContext:aws:logs:arn" = local.ecs_exec_log_group_arn
          }
        }
      },
      {
        # Amazon CloudWatch Logs User Guide - Encrypt log data in CloudWatch Logs using AWS KMS
        # (Condition: kms:EncryptionContext:aws:logs:arn restricted to the WAF CloudFront log group).
        Sid       = "AllowCloudWatchLogsWafCloudfront"
        Effect    = "Allow"
        Principal = { Service = local.logs_endpoint }
        Action    = local.kms_service_actions
        Resource  = "*"
        Condition = {
          ArnEquals = {
            "kms:EncryptionContext:aws:logs:arn" = local.waf_cloudfront_log_group_arn
          }
        }
      },
      {
        # Amazon CloudWatch Logs User Guide - Encrypt log data in CloudWatch Logs using AWS KMS
        # (Condition: kms:EncryptionContext:aws:logs:arn restricted to the WAF ALB log group).
        Sid       = "AllowCloudWatchLogsWafAlb"
        Effect    = "Allow"
        Principal = { Service = local.logs_endpoint }
        Action    = local.kms_service_actions
        Resource  = "*"
        Condition = {
          ArnEquals = {
            "kms:EncryptionContext:aws:logs:arn" = local.waf_alb_log_group_arn
          }
        }
      },
      {
        # CloudWatch Logs User Guide - permissions on the calling IAM principal: the ECS
        # execution role that writes awslogs needs KMS use via logs.<region>.amazonaws.com,
        # restricted to the exact ECS task log group encryption context.
        Sid       = "AllowEcsExecutionRoleLogs"
        Effect    = "Allow"
        Principal = { AWS = local.ecs_execution_role_arn }
        Action    = local.kms_service_actions
        Resource  = "*"
        Condition = {
          StringEquals = {
            "kms:ViaService" = local.logs_endpoint
          }
          ArnEquals = {
            "kms:EncryptionContext:aws:logs:arn" = local.ecs_task_log_group_arn
          }
        }
      },
      {
        # Amazon CloudWatch Logs User Guide - Encrypt log data in CloudWatch Logs using AWS KMS
        # (Condition: kms:EncryptionContext:aws:logs:arn restricted to the CloudTrail log group).
        Sid       = "AllowCloudWatchLogsCloudTrail"
        Effect    = "Allow"
        Principal = { Service = local.logs_endpoint }
        Action    = local.kms_service_actions
        Resource  = "*"
        Condition = {
          ArnEquals = {
            "kms:EncryptionContext:aws:logs:arn" = local.cloudtrail_log_group_arn
          }
        }
      },
    ]
  })

  # Dedicated AWS KMS key policy for the security alerts SNS topic (block 4c). It contains only
  # the module key administration statement and the two service statements AWS documents for
  # encrypted SNS topics: CloudWatch alarms (scoped by aws:SourceAccount and the four alarm
  # ARNs) and EventBridge (no aws:SourceAccount, aws:SourceArn or aws:SourceOrgID because SNS
  # documents those source conditions are not compatible with EventBridge to encrypted topics).
  alerts_key_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "KeyAdministration4c"
        Effect    = "Allow"
        Principal = { AWS = local.account_root_arn }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        # Amazon SNS Developer Guide - Managing Amazon SNS encryption keys and costs, "Enable
        # compatibility between event sources from AWS services and encrypted topics" and
        # Amazon CloudWatch User Guide - Notifying users on alarm changes (SourceArn is the
        # ARN of the alarm that is sending notifications).
        Sid       = "AllowCloudWatchAlarmsSnsPublish"
        Effect    = "Allow"
        Principal = { Service = "cloudwatch.amazonaws.com" }
        Action    = ["kms:GenerateDataKey*", "kms:Decrypt"]
        Resource  = "*"
        Condition = {
          StringEquals = {
            "aws:SourceAccount" = var.account_id
          }
          ArnEquals = {
            "aws:SourceArn" = [
              local.security_alarm_arns.root_login,
              local.security_alarm_arns.iam_policy_changes,
              local.security_alarm_arns.security_group_changes,
              local.security_alarm_arns.disable_key_rotation,
            ]
          }
        }
      },
      {
        # Amazon SNS Developer Guide - Managing Amazon SNS encryption keys and costs:
        # EventBridge-to-encrypted topics require this service principal statement with
        # kms:GenerateDataKey* and kms:Decrypt; the same guide states that aws:SourceAccount,
        # aws:SourceArn and aws:SourceOrgID are not supported in the key policy for this path,
        # so no Condition is declared here. AWS KMS Developer Guide - Key policies: Resource
        # "*" in a key policy means this KMS key.
        Sid       = "AllowEventBridgeSnsPublish"
        Effect    = "Allow"
        Principal = { Service = "events.amazonaws.com" }
        Action    = ["kms:GenerateDataKey*", "kms:Decrypt"]
        Resource  = "*"
      },
    ]
  })

  # RDS customer managed key policy. AWS KMS Developer Guide - Default key policy:
  # the account root principal with kms:* is the default policy statement that lets the
  # account delegate key permissions through IAM policies; it does not itself restrict key
  # use. No root-principal kms:ViaService statement is kept here because it would duplicate
  # that kms:* administration. RDS' own guidance (Amazon RDS User Guide - AWS KMS key
  # management) requires the calling user to hold kms:CreateGrant and kms:DescribeKey and
  # lets IAM policies restrict them (for example with kms:ViaService rds.<region>.amazonaws.com).
  # Effective restrictions therefore belong to the IAM policies of the principals that
  # create or use RDS resources.
  rds_key_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "KeyAdministration4b"
        Effect    = "Allow"
        Principal = { AWS = local.account_root_arn }
        Action    = "kms:*"
        Resource  = "*"
      },
    ]
  })
  # Secrets Manager customer managed key policy. AWS KMS Developer Guide - Default key
  # policy: the account root with kms:* delegates key permissions to IAM policies and adds
  # no restriction by itself. Secrets Manager User Guide - Secret encryption and decryption
  # (Permissions for the KMS key) notes that kms:ViaService and the SecretARN encryption
  # context can be used in IAM or key policies; the effective restriction for this module
  # is the ECS execution role IAM policy AllowDecryptAppSecretsCmk, which scopes
  # kms:Decrypt to kms:ViaService secretsmanager.<region>.amazonaws.com and the two secret
  # ARNs. No root-principal kms:ViaService statement is kept here because it would only
  # duplicate the root kms:* administration.
  secrets_key_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "KeyAdministration4b"
        Effect    = "Allow"
        Principal = { AWS = local.account_root_arn }
        Action    = "kms:*"
        Resource  = "*"
      },
    ]
  })
  # ECR customer managed key policy. Amazon ECR User Guide - Encryption at rest
  # (Required IAM permissions when using a customer managed key) states the key policy must
  # allow all AWS KMS actions for the account root; it is the default root kms:* policy that
  # delegates permissions to IAM policies. No root-principal kms:ViaService statement is kept
  # here because it would duplicate the root kms:* administration; any effective restriction
  # (for example kms:ViaService ecr.<region>.amazonaws.com) belongs to the IAM policy of the
  # principal that pushes or pulls images.
  ecr_key_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "KeyAdministration4b"
        Effect    = "Allow"
        Principal = { AWS = local.account_root_arn }
        Action    = "kms:*"
        Resource  = "*"
      },
    ]
  })
  # DynamoDB customer managed key policy. AWS KMS Developer Guide - Default key policy:
  # the account root with kms:* delegates key permissions to IAM policies; no root
  # kms:ViaService statement is kept because it would only duplicate that administration.
  # The effective restriction for the application is AllowTaskRoleTableUse, bound to the
  # ECS task role only: DynamoDB accesses an encrypted table with kms:Decrypt on behalf of
  # the calling principal (Amazon DynamoDB Developer Guide - DynamoDB encryption at rest
  # usage notes, "Key policy for a customer managed key" and CloudTrail Decrypt event).
  # DynamoDB sends aws:dynamodb:tableName and aws:dynamodb:subscriberId (account ID) as the
  # encryption context ("DynamoDB encryption context") and kms:ViaService restricts the
  # request to dynamodb.<region>.amazonaws.com.
  dynamodb_key_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "KeyAdministration4b"
        Effect    = "Allow"
        Principal = { AWS = local.account_root_arn }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "AllowTaskRoleTableUse"
        Effect    = "Allow"
        Principal = { AWS = local.ecs_task_role_arn }
        Action    = ["kms:Decrypt"]
        Resource  = "*"
        Condition = {
          StringEquals = {
            "kms:ViaService"                                  = local.dynamodb_endpoint
            "kms:EncryptionContext:aws:dynamodb:tableName"    = local.dynamodb_table_name
            "kms:EncryptionContext:aws:dynamodb:subscriberId" = var.account_id
          }
        }
      },
    ]
  })
  # ECS Fargate ephemeral storage customer managed key policy. Amazon ECS Developer Guide -
  # Create an encryption key for Fargate ephemeral storage (fargate-create-storage-key.html):
  # fargate.amazonaws.com requires kms:GenerateDataKeyWithoutPlaintext and kms:CreateGrant,
  # both restricted with the cluster encryption context (aws:ecs:clusterAccount and
  # aws:ecs:clusterName) and the grant restricted to Decrypt with
  # ForAllValues:StringEquals kms:GrantOperations. No Principal AWS "*".
  ecs_key_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "KeyAdministration4b"
        Effect    = "Allow"
        Principal = { AWS = local.account_root_arn }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "AllowFargateGenerateDataKey"
        Effect    = "Allow"
        Principal = { Service = "fargate.amazonaws.com" }
        Action    = ["kms:GenerateDataKeyWithoutPlaintext"]
        Resource  = "*"
        Condition = {
          StringEquals = {
            "kms:EncryptionContext:aws:ecs:clusterAccount" = var.account_id
            "kms:EncryptionContext:aws:ecs:clusterName"    = local.ecs_cluster_name
          }
        }
      },
      {
        Sid       = "AllowFargateCreateGrant"
        Effect    = "Allow"
        Principal = { Service = "fargate.amazonaws.com" }
        Action    = ["kms:CreateGrant"]
        Resource  = "*"
        Condition = {
          StringEquals = {
            "kms:EncryptionContext:aws:ecs:clusterAccount" = var.account_id
            "kms:EncryptionContext:aws:ecs:clusterName"    = local.ecs_cluster_name
          }
          "ForAllValues:StringEquals" = {
            "kms:GrantOperations" = ["Decrypt"]
          }
        }
      },
    ]
  })
}

resource "aws_kms_key" "s3" {
  description             = "${var.name_prefix} S3 logs and delivery CMK (block 4a)"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = local.s3_key_policy
  tags                    = merge(local.common_tags, { Name = "${var.name_prefix}-s3" })
}

resource "aws_kms_alias" "s3" {
  name          = "alias/${var.name_prefix}-s3"
  target_key_id = aws_kms_key.s3.key_id
}

resource "aws_kms_key" "logs" {
  description             = "${var.name_prefix} CloudWatch Logs CMK (block 4a)"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = local.logs_key_policy
  tags                    = merge(local.common_tags, { Name = "${var.name_prefix}-logs" })
}

resource "aws_kms_alias" "logs" {
  name          = "alias/${var.name_prefix}-logs"
  target_key_id = aws_kms_key.logs.key_id
}

resource "aws_kms_key" "alerts" {
  description             = "${var.name_prefix} security alerts SNS topic CMK (block 4c)"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = local.alerts_key_policy
  tags                    = merge(local.block4c_tags, { Name = "${var.name_prefix}-alerts" })
}

resource "aws_kms_alias" "alerts" {
  name          = "alias/${var.name_prefix}-alerts"
  target_key_id = aws_kms_key.alerts.key_id
}

resource "aws_kms_key" "rds" {
  description             = "${var.name_prefix} RDS PostgreSQL, master secret and Performance Insights CMK (block 4b)"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = local.rds_key_policy
  tags                    = merge(local.block4b_tags, { Name = "${var.name_prefix}-rds" })
}

resource "aws_kms_alias" "rds" {
  name          = "alias/${var.name_prefix}-rds"
  target_key_id = aws_kms_key.rds.key_id
}

resource "aws_kms_key" "secrets" {
  description             = "${var.name_prefix} application secrets CMK (block 4b)"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = local.secrets_key_policy
  tags                    = merge(local.block4b_tags, { Name = "${var.name_prefix}-secrets" })
}

resource "aws_kms_alias" "secrets" {
  name          = "alias/${var.name_prefix}-secrets"
  target_key_id = aws_kms_key.secrets.key_id
}

resource "aws_kms_key" "ecr" {
  description             = "${var.name_prefix} ECR repository CMK (block 4b)"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = local.ecr_key_policy
  tags                    = merge(local.block4b_tags, { Name = "${var.name_prefix}-ecr" })
}

resource "aws_kms_alias" "ecr" {
  name          = "alias/${var.name_prefix}-ecr"
  target_key_id = aws_kms_key.ecr.key_id
}

resource "aws_kms_key" "dynamodb" {
  description             = "${var.name_prefix} DynamoDB rate limit table CMK (block 4b)"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = local.dynamodb_key_policy
  tags                    = merge(local.block4b_tags, { Name = "${var.name_prefix}-dynamodb" })
}

resource "aws_kms_alias" "dynamodb" {
  name          = "alias/${var.name_prefix}-dynamodb"
  target_key_id = aws_kms_key.dynamodb.key_id
}

resource "aws_kms_key" "ecs" {
  description             = "${var.name_prefix} ECS cluster and Fargate ephemeral storage CMK (block 4b)"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = local.ecs_key_policy
  tags                    = merge(local.block4b_tags, { Name = "${var.name_prefix}-ecs" })
}

resource "aws_kms_alias" "ecs" {
  name          = "alias/${var.name_prefix}-ecs"
  target_key_id = aws_kms_key.ecs.key_id
}
