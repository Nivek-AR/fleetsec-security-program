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
    ]
  })

  # RDS customer managed key policy. AWS RDS User Guide - AWS KMS key management:
  # RDS acts on behalf of the user who creates or changes the DB instance; the user
  # needs kms:CreateGrant and kms:DescribeKey, and AWS recommends the kms:ViaService
  # condition with rds.<region>.amazonaws.com to restrict the key to RDS requests.
  # The account root keeps key administration so IAM policies can delegate the
  # documented permissions. No Principal AWS "*".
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
      {
        Sid       = "AllowRdsViaService"
        Effect    = "Allow"
        Principal = { AWS = local.account_root_arn }
        Action = [
          "kms:CreateGrant",
          "kms:Decrypt",
          "kms:DescribeKey",
          "kms:GenerateDataKey",
          "kms:GenerateDataKeyWithoutPlaintext",
          "kms:ReEncryptFrom",
          "kms:ReEncryptTo",
        ]
        Resource = "*"
        Condition = {
          StringEquals = {
            "kms:ViaService" = local.rds_endpoint
          }
        }
      },
    ]
  })
  # Secrets Manager customer managed key policy. AWS Secrets Manager User Guide -
  # Secret encryption and decryption ("Permissions for the KMS key"): Secrets Manager
  # acts on behalf of the user; kms:ViaService with secretsmanager.<region>.amazonaws.com
  # restricts key use to requests that originate in Secrets Manager. The account root
  # keeps key administration so IAM policies can delegate the documented permissions.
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
      {
        Sid       = "AllowSecretsManagerViaService"
        Effect    = "Allow"
        Principal = { AWS = local.account_root_arn }
        Action = [
          "kms:Decrypt",
          "kms:DescribeKey",
          "kms:Encrypt",
          "kms:GenerateDataKey",
          "kms:GenerateDataKeyWithoutPlaintext",
          "kms:ReEncryptFrom",
          "kms:ReEncryptTo",
        ]
        Resource = "*"
        Condition = {
          StringEquals = {
            "kms:ViaService" = local.secrets_endpoint
          }
        }
      },
    ]
  })
  # ECR customer managed key policy. Amazon ECR User Guide - Encryption at rest
  # ("Required IAM permissions when using a customer managed key"): the key policy must
  # allow all AWS KMS actions for the account root so the key stays manageable, and
  # kms:ViaService with ecr.<region>.amazonaws.com restricts use to requests that
  # originate in Amazon ECR. No Principal AWS "*".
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
      {
        Sid       = "AllowEcrViaService"
        Effect    = "Allow"
        Principal = { AWS = local.account_root_arn }
        Action = [
          "kms:CreateGrant",
          "kms:Decrypt",
          "kms:DescribeKey",
          "kms:GenerateDataKey",
          "kms:GenerateDataKeyWithoutPlaintext",
          "kms:ReEncryptFrom",
          "kms:ReEncryptTo",
          "kms:RetireGrant",
        ]
        Resource = "*"
        Condition = {
          StringEquals = {
            "kms:ViaService" = local.ecr_endpoint
          }
        }
      },
    ]
  })
  # DynamoDB customer managed key policy. Amazon DynamoDB Developer Guide -
  # Encryption at rest / Managing encrypted tables and AWS KMS Developer Guide -
  # kms:ViaService: DynamoDB calls AWS KMS on behalf of the caller; kms:ViaService
  # with dynamodb.<region>.amazonaws.com restricts key use to requests that originate
  # in DynamoDB. The account root keeps key administration so IAM policies and
  # grants can delegate the documented permissions. No Principal AWS "*".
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
        Sid       = "AllowDynamoDbViaService"
        Effect    = "Allow"
        Principal = { AWS = local.account_root_arn }
        Action = [
          "kms:CreateGrant",
          "kms:Decrypt",
          "kms:DescribeKey",
          "kms:GenerateDataKey",
          "kms:GenerateDataKeyWithoutPlaintext",
          "kms:ReEncryptFrom",
          "kms:ReEncryptTo",
        ]
        Resource = "*"
        Condition = {
          StringEquals = {
            "kms:ViaService" = local.dynamodb_endpoint
          }
        }
      },
      {
        # The ECS task role has only DynamoDB data actions in its IAM policy; AWS KMS
        # Developer Guide "Encryption context" documents aws:dynamodb:tableName as the
        # DynamoDB encryption context, and kms:ViaService restricts key use to requests
        # that originate in DynamoDB for this exact table.
        Sid       = "AllowTaskRoleTableUse"
        Effect    = "Allow"
        Principal = { AWS = local.ecs_task_role_arn }
        Action = [
          "kms:Decrypt",
          "kms:DescribeKey",
          "kms:GenerateDataKey",
        ]
        Resource = "*"
        Condition = {
          StringEquals = {
            "kms:ViaService"                               = local.dynamodb_endpoint
            "kms:EncryptionContext:aws:dynamodb:tableName" = local.dynamodb_table_name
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
