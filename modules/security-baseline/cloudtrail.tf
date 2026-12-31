resource "aws_cloudwatch_log_group" "cloudtrail" {
  name              = local.cloudtrail_log_group_name
  retention_in_days = 365
  kms_key_id        = aws_kms_key.logs.arn
  tags              = merge(local.block4c_tags, { Name = local.cloudtrail_log_group_name })
}

locals {
  cloudtrail_logs_assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # AWS CloudTrail User Guide - Sending events to CloudWatch Logs and IAM User Guide -
        # The confused deputy problem: trust cloudtrail.amazonaws.com with sts:AssumeRole
        # restricted by the trail ARN and the owning account.
        Sid    = "CloudTrailCloudWatchLogsAssumeRole"
        Effect = "Allow"
        Principal = {
          Service = "cloudtrail.amazonaws.com"
        }
        Action = "sts:AssumeRole"
        Condition = {
          StringEquals = {
            "aws:SourceAccount" = var.account_id
          }
          ArnEquals = {
            "aws:SourceArn" = local.trail_arn
          }
        }
      }
    ]
  })

  cloudtrail_logs_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # AWS CloudTrail User Guide - Role policy document for CloudTrail to use CloudWatch
        # Logs for monitoring: create the log stream in this log group and put events only on
        # the streams of that exact log group.
        Sid      = "AllowCloudTrailLogWrites"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = [local.cloudtrail_log_group_arn, local.cloudtrail_log_stream_arn_scope]
      }
    ]
  })
}

resource "aws_iam_role" "cloudtrail_logs" {
  name               = local.cloudtrail_role_name
  assume_role_policy = local.cloudtrail_logs_assume_role_policy
  tags               = merge(local.block4c_tags, { Name = local.cloudtrail_role_name })
}

resource "aws_iam_role_policy" "cloudtrail_logs" {
  name   = "${local.cloudtrail_role_name}-policy"
  role   = aws_iam_role.cloudtrail_logs.id
  policy = local.cloudtrail_logs_role_policy
}

resource "aws_cloudtrail" "main" {
  #checkov:skip=CKV_AWS_252:Accepted risk (not a false positive): the ficha does not require CloudTrail delivery SNS notifications; the security signal comes from the CloudWatch alarms. Owner Kevin Avilez, 2026-12-29. Reference: docs/security-pipeline.md B4-03; docs/terraform-baseline.md block 4c.
  name                          = local.trail_name
  s3_bucket_name                = local.logs_bucket_name
  is_multi_region_trail         = true
  enable_log_file_validation    = true
  include_global_service_events = true
  kms_key_id                    = aws_kms_key.s3.arn
  cloud_watch_logs_group_arn    = "${local.cloudtrail_log_group_arn}:*"
  cloud_watch_logs_role_arn     = local.cloudtrail_role_arn
  tags                          = merge(local.common_tags, { Name = local.trail_name })

  # Advanced event selectors (AWS CloudTrail User Guide - Logging data events with CloudTrail and
  # Logging management events, consulted 2026-12-31): the management selector keeps all read and
  # write management events because no readOnly field selector is declared (official example
  # eventCategory = Management); the S3 data selector logs GetObject data events and excludes the
  # trail's own logs bucket with resources.ARN NotStartsWith and the exact bucket ARN plus trailing
  # slash. Basic event_selector and exclude_management_event_sources are not declared.
  advanced_event_selector {
    name = "management-events-read-write"
    field_selector {
      field  = "eventCategory"
      equals = ["Management"]
    }
  }

  advanced_event_selector {
    name = "s3-object-get-events-excluding-trail-bucket"
    field_selector {
      field  = "eventCategory"
      equals = ["Data"]
    }
    field_selector {
      field  = "resources.type"
      equals = ["AWS::S3::Object"]
    }
    field_selector {
      field  = "eventName"
      equals = ["GetObject"]
    }
    field_selector {
      field           = "resources.ARN"
      not_starts_with = ["${local.logs_bucket_arn}/"]
    }
  }

  depends_on = [
    aws_s3_bucket_policy.logs,
    aws_kms_key.s3,
    aws_cloudwatch_log_group.cloudtrail,
    aws_iam_role_policy.cloudtrail_logs,
  ]
}
