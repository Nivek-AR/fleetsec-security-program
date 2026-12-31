resource "aws_iam_account_password_policy" "main" {
  minimum_password_length        = 14
  max_password_age               = 90
  password_reuse_prevention      = 24
  require_lowercase_characters   = true
  require_uppercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  allow_users_to_change_password = true
}

locals {
  flow_logs_assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "VpcFlowLogsAssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "vpc-flow-logs.amazonaws.com"
        }
        Action = "sts:AssumeRole"
        # AWS VPC User Guide - IAM role for publishing flow logs to CloudWatch Logs:
        # confused deputy prevention with aws:SourceAccount and aws:SourceArn.
        # The source ARN keeps the documented wildcard for the flow log ID because the
        # role is created before the flow log (ARN documented as arn:aws:ec2:<region>:<account>:vpc-flow-log/*).
        Condition = {
          StringEquals = {
            "aws:SourceAccount" = var.account_id
          }
          ArnLike = {
            "aws:SourceArn" = local.flow_log_arn_scope
          }
        }
      }
    ]
  })

  flow_logs_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "AllowLogGroupScopedCreation"
        Effect   = "Allow"
        Action   = ["logs:CreateLogGroup"]
        Resource = [local.flow_log_group_arn]
      },
      {
        Sid      = "AllowLogStreamWrites"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]
        Resource = [local.flow_log_group_arn, "${local.flow_log_group_arn}:*"]
      },
      {
        # logs:DescribeLogGroups does not support resource-level permissions.
        Sid      = "AllowDescribeLogGroups"
        Effect   = "Allow"
        Action   = ["logs:DescribeLogGroups"]
        Resource = "*"
      }
    ]
  })
}

resource "aws_iam_role" "flow_logs" {
  name               = local.flow_logs_role_name
  assume_role_policy = local.flow_logs_assume_role_policy
  tags               = merge(local.common_tags, { Name = local.flow_logs_role_name })
}

resource "aws_iam_role_policy" "flow_logs" {
  name   = "${local.flow_logs_role_name}-policy"
  role   = aws_iam_role.flow_logs.id
  policy = local.flow_logs_role_policy
}

locals {
  # AWS ECS Developer Guide - Amazon ECS task IAM role / task execution IAM role:
  # confused deputy prevention with exact aws:SourceAccount and the documented
  # aws:SourceArn wildcard arn:aws:ecs:<region>:<account>:* (using a specific cluster
  # is not supported by AWS; the wildcard covers all clusters of the account).
  ecs_tasks_trust_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "EcsTasksAssumeRole"
        Effect    = "Allow"
        Principal = { Service = "ecs-tasks.amazonaws.com" }
        Action    = "sts:AssumeRole"
        Condition = {
          StringEquals = {
            "aws:SourceAccount" = var.account_id
          }
          ArnLike = {
            "aws:SourceArn" = local.ecs_source_arn_scope
          }
        }
      }
    ]
  })

  # Base policy with values known at plan time so the gate can validate the single
  # declared Resource "*" exception (ecr:GetAuthorizationToken) and the log-stream
  # wildcard. AWS ECS Developer Guide - Task execution IAM role: ECR image pull and
  # CloudWatch Logs permissions for the awslogs driver.
  ecs_execution_base_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # ecr:GetAuthorizationToken does not support resource-level permissions: it is
        # the only declared Resource "*" exception of this role.
        Sid      = "AllowEcrAuthorizationToken"
        Effect   = "Allow"
        Action   = ["ecr:GetAuthorizationToken"]
        Resource = "*"
      },
      {
        Sid    = "AllowEcrRepositoryPull"
        Effect = "Allow"
        Action = [
          "ecr:BatchCheckLayerAvailability",
          "ecr:BatchGetImage",
          "ecr:GetDownloadUrlForLayer",
        ]
        Resource = [local.ecr_repository_arn]
      },
      {
        Sid      = "AllowEcsTaskLogWrites"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = [local.ecs_task_log_group_arn, "${local.ecs_task_log_group_arn}:*"]
      },
    ]
  })

  # Task role: only the DynamoDB data actions that DynamoDbRateLimitStore really uses
  # (GetItem, PutItem, DeleteItem, including the conditional PutItem/DeleteItem writes)
  # on the table ARN. Nothing else; KMS use for the encrypted table is granted in the
  # DynamoDB CMK key policy (AllowTaskRoleTableUse) with only kms:Decrypt for the task
  # role and the exact kms:ViaService/aws:dynamodb:tableName/aws:dynamodb:subscriberId
  # conditions.
  ecs_task_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowRateLimitTableDataOperations"
        Effect = "Allow"
        Action = [
          "dynamodb:GetItem",
          "dynamodb:PutItem",
          "dynamodb:DeleteItem",
        ]
        Resource = [local.dynamodb_table_arn]
      }
    ]
  })
}

resource "aws_iam_role" "ecs_execution" {
  name               = local.ecs_execution_role_name
  assume_role_policy = local.ecs_tasks_trust_policy
  tags               = merge(local.block4b_tags, { Name = local.ecs_execution_role_name })
}

resource "aws_iam_role_policy" "ecs_execution_base" {
  name   = "${local.ecs_execution_role_name}-base"
  role   = aws_iam_role.ecs_execution.id
  policy = local.ecs_execution_base_policy
}

resource "aws_iam_role_policy" "ecs_execution_secrets" {
  name = "${local.ecs_execution_role_name}-secrets"
  role = aws_iam_role.ecs_execution.id

  # App secrets (JWT, HMAC and FleetPay) and the RDS-managed master user credential, read by
  # the ECS task execution role only. Secret ARNs, the RDS-managed secret ARN and the CMK ARNs
  # are computed at apply, so this policy is unknown at plan time; the gate tolerates it only
  # with the references to the app secrets and the secrets CMK declared by the baseline.
  # Secrets Manager User Guide - Secret encryption and decryption: Secrets Manager acts on
  # behalf of the caller; kms:ViaService restricts use to Secrets Manager and
  # kms:EncryptionContext:SecretARN restricts decryption to the exact secret ARNs. The task
  # role is unchanged and receives none of these permissions.
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AllowReadAppSecrets"
        Effect = "Allow"
        Action = ["secretsmanager:GetSecretValue"]
        Resource = [
          aws_secretsmanager_secret.jwt_signing_key.arn,
          aws_secretsmanager_secret.auth_account_hmac_key.arn,
          aws_secretsmanager_secret.fleetpay_api_key.arn,
        ]
      },
      {
        Sid      = "AllowDecryptAppSecretsCmk"
        Effect   = "Allow"
        Action   = ["kms:Decrypt"]
        Resource = [aws_kms_key.secrets.arn]
        Condition = {
          StringEquals = {
            "kms:ViaService" = local.secrets_endpoint
            "kms:EncryptionContext:SecretARN" = [
              aws_secretsmanager_secret.jwt_signing_key.arn,
              aws_secretsmanager_secret.auth_account_hmac_key.arn,
              aws_secretsmanager_secret.fleetpay_api_key.arn,
            ]
          }
        }
      },
      {
        Sid      = "AllowReadRdsMasterSecret"
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue"]
        Resource = [aws_db_instance.main.master_user_secret[0].secret_arn]
      },
      {
        Sid      = "AllowDecryptRdsMasterSecretCmk"
        Effect   = "Allow"
        Action   = ["kms:Decrypt"]
        Resource = [aws_kms_key.rds.arn]
        Condition = {
          StringEquals = {
            "kms:ViaService"                  = local.secrets_endpoint
            "kms:EncryptionContext:SecretARN" = aws_db_instance.main.master_user_secret[0].secret_arn
          }
        }
      },
    ]
  })
}

resource "aws_iam_role" "ecs_task" {
  name               = local.ecs_task_role_name
  assume_role_policy = local.ecs_tasks_trust_policy
  tags               = merge(local.block4b_tags, { Name = local.ecs_task_role_name })
}

resource "aws_iam_role_policy" "ecs_task" {
  name   = "${local.ecs_task_role_name}-policy"
  role   = aws_iam_role.ecs_task.id
  policy = local.ecs_task_role_policy
}
