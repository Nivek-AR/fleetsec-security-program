# Block 4c: security alerts topic, CloudTrail metric filters and alarms.
# The topic is encrypted with its dedicated alerts CMK (aws_kms_key.alerts). The alerts key
# policy grants cloudwatch.amazonaws.com (conditional on the four alarm ARNs) and
# events.amazonaws.com (without source conditions, which SNS documents are not supported for
# EventBridge-to-encrypted topics). The topic policy allows SNS:Publish only for those two
# services, scoped by aws:SourceAccount and aws:SourceArn, and keeps topic administration for
# the owning account.

locals {
  security_alerts_topic_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # Amazon SNS API permissions: Actions and resources reference. Owning-account
        # administration of the topic; SNS:Publish is intentionally excluded here and
        # allowed only for the two service principals below.
        Sid       = "AllowOwningAccountTopicAdministration"
        Effect    = "Allow"
        Principal = { AWS = local.account_root_arn }
        Action = [
          "sns:AddPermission",
          "sns:DeleteTopic",
          "sns:GetTopicAttributes",
          "sns:ListSubscriptionsByTopic",
          "sns:RemovePermission",
          "sns:SetTopicAttributes",
          "sns:Subscribe",
        ]
        Resource = local.security_alert_topic_arn
      },
      {
        # Amazon CloudWatch User Guide - Notifying users on alarm changes: aws:SourceArn
        # must be the ARN of the alarm that is sending notifications; aws:SourceAccount
        # restricts the owning account (confused deputy prevention).
        Sid       = "AllowCloudWatchAlarmsPublish"
        Effect    = "Allow"
        Principal = { Service = "cloudwatch.amazonaws.com" }
        Action    = ["sns:Publish"]
        Resource  = local.security_alert_topic_arn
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
        # Amazon SNS Developer Guide - Example cases for Amazon SNS access control: services
        # publish with aws:SourceAccount and aws:SourceArn. Only the central EventBridge rule
        # in us-east-1 may publish to the alerts topic.
        Sid       = "AllowCentralEventBridgeRulePublish"
        Effect    = "Allow"
        Principal = { Service = "events.amazonaws.com" }
        Action    = ["sns:Publish"]
        Resource  = local.security_alert_topic_arn
        Condition = {
          StringEquals = {
            "aws:SourceAccount" = var.account_id
          }
          ArnEquals = {
            "aws:SourceArn" = local.guardduty_central_rule_arn
          }
        }
      },
    ]
  })
}

resource "aws_sns_topic" "security_alerts" {
  name              = local.security_alert_topic_name
  kms_master_key_id = aws_kms_key.alerts.arn
  tags              = merge(local.block4c_tags, { Name = local.security_alert_topic_name })
}

resource "aws_sns_topic_policy" "security_alerts" {
  arn    = local.security_alert_topic_arn
  policy = local.security_alerts_topic_policy

  depends_on = [aws_sns_topic.security_alerts]
}

resource "aws_sns_topic_subscription" "security_alerts_email" {
  topic_arn = local.security_alert_topic_arn
  protocol  = "email"
  endpoint  = var.security_alert_email

  depends_on = [
    aws_sns_topic.security_alerts,
    aws_sns_topic_policy.security_alerts,
  ]
}

# CloudWatch.1 / CIS AWS Foundations Benchmark v1.4 4.3.
resource "aws_cloudwatch_log_metric_filter" "root_login" {
  name           = local.security_metric_filter_names.root_login
  log_group_name = local.cloudtrail_log_group_name
  pattern        = local.security_metric_patterns.root_login

  metric_transformation {
    name          = local.security_metric_names.root_login
    namespace     = "LogMetrics"
    value         = "1"
    default_value = 0
  }
}

# CloudWatch.4 / CIS AWS Foundations Benchmark v1.4 4.4. The AWS recommended pattern targets
# only events coming from IAM API calls; AWS documents that it differs from the CIS guidance.
resource "aws_cloudwatch_log_metric_filter" "iam_policy_changes" {
  name           = local.security_metric_filter_names.iam_policy_changes
  log_group_name = local.cloudtrail_log_group_name
  pattern        = local.security_metric_patterns.iam_policy_changes

  metric_transformation {
    name          = local.security_metric_names.iam_policy_changes
    namespace     = "LogMetrics"
    value         = "1"
    default_value = 0
  }
}

# CloudWatch.10 / CIS AWS Foundations Benchmark v1.4 4.10.
resource "aws_cloudwatch_log_metric_filter" "security_group_changes" {
  name           = local.security_metric_filter_names.security_group_changes
  log_group_name = local.cloudtrail_log_group_name
  pattern        = local.security_metric_patterns.security_group_changes

  metric_transformation {
    name          = local.security_metric_names.security_group_changes
    namespace     = "LogMetrics"
    value         = "1"
    default_value = 0
  }
}

# Block 4c ficha requirement: DisableKeyRotation (not the CIS 4.7 pattern).
resource "aws_cloudwatch_log_metric_filter" "disable_key_rotation" {
  name           = local.security_metric_filter_names.disable_key_rotation
  log_group_name = local.cloudtrail_log_group_name
  pattern        = local.security_metric_patterns.disable_key_rotation

  metric_transformation {
    name          = local.security_metric_names.disable_key_rotation
    namespace     = "LogMetrics"
    value         = "1"
    default_value = 0
  }
}

resource "aws_cloudwatch_metric_alarm" "root_login" {
  alarm_name          = local.security_alarm_names.root_login
  alarm_description   = "Root user login detected (CloudWatch.1 / CIS AWS Foundations Benchmark v1.4 4.3)"
  namespace           = "LogMetrics"
  metric_name         = local.security_metric_names.root_login
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [local.security_alert_topic_arn]
  tags                = merge(local.block4c_tags, { Name = local.security_alarm_names.root_login })
}

resource "aws_cloudwatch_metric_alarm" "iam_policy_changes" {
  alarm_name          = local.security_alarm_names.iam_policy_changes
  alarm_description   = "IAM policy changes detected (CloudWatch.4 / CIS AWS Foundations Benchmark v1.4 4.4)"
  namespace           = "LogMetrics"
  metric_name         = local.security_metric_names.iam_policy_changes
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [local.security_alert_topic_arn]
  tags                = merge(local.block4c_tags, { Name = local.security_alarm_names.iam_policy_changes })
}

resource "aws_cloudwatch_metric_alarm" "security_group_changes" {
  alarm_name          = local.security_alarm_names.security_group_changes
  alarm_description   = "Security group changes detected (CloudWatch.10 / CIS AWS Foundations Benchmark v1.4 4.10)"
  namespace           = "LogMetrics"
  metric_name         = local.security_metric_names.security_group_changes
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [local.security_alert_topic_arn]
  tags                = merge(local.block4c_tags, { Name = local.security_alarm_names.security_group_changes })
}

resource "aws_cloudwatch_metric_alarm" "disable_key_rotation" {
  alarm_name          = local.security_alarm_names.disable_key_rotation
  alarm_description   = "KMS key rotation disabled detected (block 4c ficha requirement)"
  namespace           = "LogMetrics"
  metric_name         = local.security_metric_names.disable_key_rotation
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [local.security_alert_topic_arn]
  tags                = merge(local.block4c_tags, { Name = local.security_alarm_names.disable_key_rotation })
}
