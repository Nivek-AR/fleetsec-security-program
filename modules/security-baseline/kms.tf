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
      # (required statement: Principal cloudtrail.amazonaws.com, kms:DescribeKey,
      # concrete key ARN as Resource and aws:SourceArn of the trail). The plan-time
      # mirror keeps Resource "*" so the policy stays known for the plan gate; the
      # applied policy below replaces it with the concrete aws_kms_key.s3.arn.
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
    ]
  })
}

resource "aws_kms_key" "s3" {
  description             = "${var.name_prefix} S3 logs and delivery CMK (block 4a)"
  enable_key_rotation     = true
  deletion_window_in_days = 30
  policy                  = local.s3_key_policy
  tags                    = merge(local.common_tags, { Name = "${var.name_prefix}-s3" })

  # The applied policy lives in aws_kms_key_policy.s3 so the CloudTrail DescribeKey
  # statement can use the concrete key ARN; Terraform cannot reference a resource's
  # own arn from its inline policy. The inline policy keeps the plan gate able to
  # inspect every statement with known values.
  lifecycle {
    ignore_changes = [policy]
  }
}

resource "aws_kms_key_policy" "s3" {
  key_id = aws_kms_key.s3.id
  # Applied key policy: identical to the plan-time mirror except the CloudTrail
  # DescribeKey statement uses the concrete CMK ARN required by the official guide.
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      for statement in local.s3_key_policy_statements :
      statement.Sid == "AllowCloudTrailDescribeKey" ? merge(statement, { Resource = aws_kms_key.s3.arn }) : statement
    ]
  })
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
