# Block 4c: GuardDuty across the 17 commercial Regions enabled by default, with S3 Protection
# (S3_DATA_EVENTS) and Malware Protection for EC2 (EBS_MALWARE_PROTECTION), plus optional
# explicit commercial opt-in Regions in guardduty_opt_in_regions (default []). The listed opt-in
# Regions must be enabled in the account before deployment; the actual account state is not
# queried (no data sources). No data sources are used; both region lists are validated variables.
#
# HIGH and CRITICAL GuardDuty findings (severity >= 7.0; HIGH is 7.0-8.9 and CRITICAL is
# 9.0-10.0) are forwarded from the other Regions to the us-east-1 default event bus through a
# shared IAM role. A single rule in us-east-1 publishes both local and forwarded findings to the
# security alerts topic. No rule forwards us-east-1 findings to its own bus. No event bus policy
# is created: the EventBridge default bus allows events from the same account; AWS documents
# resource-based bus policies as needed for another account.

locals {
  guardduty_forwarding_regions = [
    for region in local.guardduty_all_regions : region if region != var.aws_region
  ]
  guardduty_forward_rule_name = "${var.name_prefix}-guardduty-high-forward"
  guardduty_forward_rule_arns = [
    for region in local.guardduty_forwarding_regions :
    "arn:aws:events:${region}:${var.account_id}:rule/${local.guardduty_forward_rule_name}"
  ]
  guardduty_forward_role_name = "${var.name_prefix}-guardduty-events-forward"
  guardduty_forward_role_arn  = "arn:aws:iam::${var.account_id}:role/${local.guardduty_forward_role_name}"
  central_event_bus_arn       = "arn:aws:events:${var.aws_region}:${var.account_id}:event-bus/default"

  guardduty_event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    detail = {
      severity = [
        {
          numeric = [">=", 7]
        }
      ]
    }
  })

  guardduty_forward_trust_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # IAM User Guide - The confused deputy problem and Amazon EventBridge User Guide - IAM
        # roles for sending events to targets: EventBridge assumes this role to call PutEvents
        # on the central default bus, restricted to the owning account and the 16 forwarding
        # rule ARNs.
        Sid       = "GuardDutyEventsForwardAssumeRole"
        Effect    = "Allow"
        Principal = { Service = "events.amazonaws.com" }
        Action    = "sts:AssumeRole"
        Condition = {
          StringEquals = {
            "aws:SourceAccount" = var.account_id
          }
          ArnEquals = {
            "aws:SourceArn" = local.guardduty_forward_rule_arns
          }
        }
      }
    ]
  })

  guardduty_forward_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # Amazon EventBridge User Guide - Event bus targets: the sender role grants only
        # events:PutEvents on the exact ARN of the us-east-1 default event bus.
        Sid      = "AllowPutEventsToCentralDefaultBus"
        Effect   = "Allow"
        Action   = ["events:PutEvents"]
        Resource = local.central_event_bus_arn
      }
    ]
  })
}

resource "aws_guardduty_detector" "main" {
  #checkov:skip=CKV2_AWS_3:Not applicable (not a false positive): Checkov 3.4.17 GuardDutyIsEnabled.json requires a connection to aws_guardduty_organization_configuration with auto_enable or auto_enable_organization_members ALL/NEW, which only exists with AWS Organizations; this project is single-account without Organizations (ADR-0003). GuardDuty enablement in the 17 Regions is verified by terraform test (detector enable = true and features per Region). Owner Kevin Avilez, 2026-12-30. Reference: docs/adr/0003-single-account-no-organizations.md; checkov GuardDutyIsEnabled.json; docs/terraform-baseline.md block 4c.
  for_each                     = toset(local.guardduty_all_regions)
  region                       = each.key
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES"
  tags                         = merge(local.block4c_tags, { Name = "${var.name_prefix}-guardduty-${each.key}" })
}

resource "aws_guardduty_detector_feature" "s3_protection" {
  for_each    = toset(local.guardduty_all_regions)
  region      = each.key
  detector_id = aws_guardduty_detector.main[each.key].id
  name        = "S3_DATA_EVENTS"
  status      = "ENABLED"
}

resource "aws_guardduty_detector_feature" "malware_protection" {
  for_each    = toset(local.guardduty_all_regions)
  region      = each.key
  detector_id = aws_guardduty_detector.main[each.key].id
  name        = "EBS_MALWARE_PROTECTION"
  status      = "ENABLED"
}

resource "aws_iam_role" "guardduty_forward" {
  name               = local.guardduty_forward_role_name
  assume_role_policy = local.guardduty_forward_trust_policy
  tags               = merge(local.block4c_tags, { Name = local.guardduty_forward_role_name })
}

resource "aws_iam_role_policy" "guardduty_forward" {
  name   = "${local.guardduty_forward_role_name}-policy"
  role   = aws_iam_role.guardduty_forward.id
  policy = local.guardduty_forward_role_policy
}

resource "aws_cloudwatch_event_rule" "guardduty_forward" {
  for_each      = toset(local.guardduty_forwarding_regions)
  region        = each.key
  name          = local.guardduty_forward_rule_name
  description   = "Forward HIGH+ GuardDuty findings from ${each.key} to the us-east-1 default event bus"
  state         = "ENABLED"
  event_pattern = local.guardduty_event_pattern
  tags          = merge(local.block4c_tags, { Name = local.guardduty_forward_rule_name })
}

resource "aws_cloudwatch_event_target" "guardduty_forward" {
  for_each  = toset(local.guardduty_forwarding_regions)
  region    = each.key
  rule      = local.guardduty_forward_rule_name
  target_id = "central-default-event-bus"
  arn       = local.central_event_bus_arn
  role_arn  = local.guardduty_forward_role_arn

  depends_on = [
    aws_cloudwatch_event_rule.guardduty_forward,
    aws_iam_role.guardduty_forward,
    aws_iam_role_policy.guardduty_forward,
  ]
}

resource "aws_cloudwatch_event_rule" "guardduty_central" {
  region        = var.aws_region
  name          = local.guardduty_central_rule_name
  description   = "Central HIGH+ GuardDuty findings alert rule in us-east-1"
  state         = "ENABLED"
  event_pattern = local.guardduty_event_pattern
  tags          = merge(local.block4c_tags, { Name = local.guardduty_central_rule_name })
}

resource "aws_cloudwatch_event_target" "guardduty_central" {
  region    = var.aws_region
  rule      = local.guardduty_central_rule_name
  target_id = "security-alerts-topic"
  arn       = local.security_alert_topic_arn

  depends_on = [
    aws_cloudwatch_event_rule.guardduty_central,
    aws_sns_topic_policy.security_alerts,
  ]
}
