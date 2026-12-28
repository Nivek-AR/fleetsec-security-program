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
