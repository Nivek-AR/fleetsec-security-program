locals {
  logs_bucket_name     = "${var.name_prefix}-logs"
  forensic_bucket_name = "${var.name_prefix}-forensic"
  flow_log_group_name  = "/${var.name_prefix}/vpc-flow-logs"
  trail_name           = "${var.name_prefix}-trail"
  flow_logs_role_name  = "${var.name_prefix}-vpc-flow-logs"

  rds_identifier           = "${var.name_prefix}-pg"
  rds_parameter_group_name = "${var.name_prefix}-postgres18"
  rds_subnet_group_name    = "${var.name_prefix}-data"
  rds_monitoring_role_name = "${var.name_prefix}-rds-monitoring"
  rds_log_group_name       = "/aws/rds/instance/${local.rds_identifier}/postgresql"
  # Full DB instance ARN used as aws:SourceArn in the Enhanced Monitoring trust policy.
  # Built from validated inputs to avoid a dependency cycle with the DB instance role reference.
  rds_instance_arn = "arn:aws:rds:${var.aws_region}:${var.account_id}:db:${local.rds_identifier}"

  jwt_secret_name      = "${var.name_prefix}-jwt-signing-key"
  hmac_secret_name     = "${var.name_prefix}-auth-account-hmac-key"
  fleetpay_secret_name = "${var.name_prefix}-fleetpay-api-key"

  ecr_repository_name = "${var.name_prefix}-api"

  dynamodb_table_name = "${var.name_prefix}-rate-limits"

  endpoints_sg_name = "${var.name_prefix}-endpoints"
  tasks_sg_name     = "${var.name_prefix}-tasks"

  ecs_cluster_name        = "${var.name_prefix}-cluster"
  ecs_execution_role_name = "${var.name_prefix}-ecs-execution"
  ecs_task_role_name      = "${var.name_prefix}-ecs-task"
  ecs_task_log_group_name = "/${var.name_prefix}/ecs/app"
  ecs_exec_log_group_name = "/${var.name_prefix}/ecs/exec"

  # ARNs are built from validated inputs so policy documents are fully known at plan time.
  logs_bucket_arn     = "arn:aws:s3:::${local.logs_bucket_name}"
  forensic_bucket_arn = "arn:aws:s3:::${local.forensic_bucket_name}"
  flow_log_group_arn  = "arn:aws:logs:${var.aws_region}:${var.account_id}:log-group:${local.flow_log_group_name}"
  trail_arn           = "arn:aws:cloudtrail:${var.aws_region}:${var.account_id}:trail/${local.trail_name}"
  flow_logs_role_arn  = "arn:aws:iam::${var.account_id}:role/${local.flow_logs_role_name}"
  account_root_arn    = "arn:aws:iam::${var.account_id}:root"
  logs_service_arn    = "arn:aws:logs:${var.aws_region}:${var.account_id}:*"
  flow_log_arn_scope  = "arn:aws:ec2:${var.aws_region}:${var.account_id}:vpc-flow-log/*"
  # Exact trail ARN for the CloudTrail encryption context. The legitimate ARN
  # wildcard patterns are the Flow Logs trust policy suffix (vpc-flow-log/*), the
  # vended log delivery source scope (arn:aws:logs:<region>:<account>:*) and the
  # ECS task role trust scope (arn:aws:ecs:<region>:<account>:*); the key policy
  # Resource "*" is KMS key semantics, not an ARN wildcard pattern.
  cloudtrail_context = local.trail_arn
  logs_endpoint      = "logs.${var.aws_region}.amazonaws.com"
  rds_endpoint       = "rds.${var.aws_region}.amazonaws.com"
  secrets_endpoint   = "secretsmanager.${var.aws_region}.amazonaws.com"
  ecr_endpoint       = "ecr.${var.aws_region}.amazonaws.com"
  dynamodb_endpoint  = "dynamodb.${var.aws_region}.amazonaws.com"

  ecs_source_arn_scope   = "arn:aws:ecs:${var.aws_region}:${var.account_id}:*"
  ecs_execution_role_arn = "arn:aws:iam::${var.account_id}:role/${local.ecs_execution_role_name}"
  ecs_task_role_arn      = "arn:aws:iam::${var.account_id}:role/${local.ecs_task_role_name}"
  ecr_repository_arn     = "arn:aws:ecr:${var.aws_region}:${var.account_id}:repository/${local.ecr_repository_name}"
  dynamodb_table_arn     = "arn:aws:dynamodb:${var.aws_region}:${var.account_id}:table/${local.dynamodb_table_name}"
  ecs_task_log_group_arn = "arn:aws:logs:${var.aws_region}:${var.account_id}:log-group:${local.ecs_task_log_group_name}"
  ecs_exec_log_group_arn = "arn:aws:logs:${var.aws_region}:${var.account_id}:log-group:${local.ecs_exec_log_group_name}"
  ecs_image_uri          = "${var.account_id}.dkr.ecr.${var.aws_region}.amazonaws.com/${local.ecr_repository_name}:${var.image_tag}"
  ecs_endpoint           = "ecs.${var.aws_region}.amazonaws.com"
  rds_log_group_arn      = "arn:aws:logs:${var.aws_region}:${var.account_id}:log-group:${local.rds_log_group_name}"

  subnet_count = length(var.az_ids)

  # CIDR blocks of the app subnets in the same order the subnets are created. Used as
  # TRUSTED_PROXY_NETWORKS so the app trusts only the ALB addresses inside the app subnets.
  app_subnet_cidrs = join(",", [
    for index in range(length(var.az_ids)) : cidrsubnet(var.vpc_cidr, 8, 10 + index)
  ])

  common_tags = merge(
    {
      Project     = "fleetsec"
      ManagedBy   = "terraform"
      Environment = var.name_prefix
      Block       = "4a"
    },
    var.tags
  )

  block4b_tags = merge(
    {
      Project     = "fleetsec"
      ManagedBy   = "terraform"
      Environment = var.name_prefix
      Block       = "4b"
    },
    var.tags
  )

  block4c_tags = merge(
    {
      Project     = "fleetsec"
      ManagedBy   = "terraform"
      Environment = var.name_prefix
      Block       = "4c"
    },
    var.tags
  )

  # Block 4c: security alerts, CloudTrail log delivery and four security metric alarms.
  security_alert_topic_name = "${var.name_prefix}-security-alerts"
  security_alert_topic_arn  = "arn:aws:sns:${var.aws_region}:${var.account_id}:${local.security_alert_topic_name}"

  cloudtrail_log_group_name       = "/${var.name_prefix}/cloudtrail"
  cloudtrail_log_group_arn        = "arn:aws:logs:${var.aws_region}:${var.account_id}:log-group:${local.cloudtrail_log_group_name}"
  cloudtrail_log_stream_arn_scope = "${local.cloudtrail_log_group_arn}:log-stream:*"
  cloudtrail_role_name            = "${var.name_prefix}-cloudtrail-logs"
  cloudtrail_role_arn             = "arn:aws:iam::${var.account_id}:role/${local.cloudtrail_role_name}"

  security_alarm_names = {
    root_login             = "${var.name_prefix}-cloudwatch-1-root-login-alarm"
    iam_policy_changes     = "${var.name_prefix}-cloudwatch-4-iam-policy-changes-alarm"
    security_group_changes = "${var.name_prefix}-cloudwatch-10-security-group-changes-alarm"
    disable_key_rotation   = "${var.name_prefix}-disable-key-rotation-alarm"
  }

  security_alarm_arns = {
    for key, name in local.security_alarm_names :
    key => "arn:aws:cloudwatch:${var.aws_region}:${var.account_id}:alarm:${name}"
  }

  security_metric_filter_names = {
    root_login             = "${var.name_prefix}-cloudwatch-1-root-login"
    iam_policy_changes     = "${var.name_prefix}-cloudwatch-4-iam-policy-changes"
    security_group_changes = "${var.name_prefix}-cloudwatch-10-security-group-changes"
    disable_key_rotation   = "${var.name_prefix}-disable-key-rotation"
  }

  security_metric_names = {
    root_login             = "${var.name_prefix}-root-login-events"
    iam_policy_changes     = "${var.name_prefix}-iam-policy-changes-events"
    security_group_changes = "${var.name_prefix}-security-group-changes-events"
    disable_key_rotation   = "${var.name_prefix}-disable-key-rotation-events"
  }

  # Exact patterns published by AWS Security Hub CSPM controls for Amazon CloudWatch
  # (CloudWatch.1, CloudWatch.4 and CloudWatch.10). DisableKeyRotation is the block 4c ficha
  # requirement (eventSource kms.amazonaws.com and eventName DisableKeyRotation), not the
  # CIS 4.7 pattern, which remains in Next Steps.
  security_metric_patterns = {
    root_login             = "{$.userIdentity.type=\"Root\" && $.userIdentity.invokedBy NOT EXISTS && $.eventType !=\"AwsServiceEvent\"}"
    iam_policy_changes     = "{($.eventSource=iam.amazonaws.com) && (($.eventName=DeleteGroupPolicy) || ($.eventName=DeleteRolePolicy) || ($.eventName=DeleteUserPolicy) || ($.eventName=PutGroupPolicy) || ($.eventName=PutRolePolicy) || ($.eventName=PutUserPolicy) || ($.eventName=CreatePolicy) || ($.eventName=DeletePolicy) || ($.eventName=CreatePolicyVersion) || ($.eventName=DeletePolicyVersion) || ($.eventName=AttachRolePolicy) || ($.eventName=DetachRolePolicy) || ($.eventName=AttachUserPolicy) || ($.eventName=DetachUserPolicy) || ($.eventName=AttachGroupPolicy) || ($.eventName=DetachGroupPolicy))}"
    security_group_changes = "{($.eventName=AuthorizeSecurityGroupIngress) || ($.eventName=AuthorizeSecurityGroupEgress) || ($.eventName=RevokeSecurityGroupIngress) || ($.eventName=RevokeSecurityGroupEgress) || ($.eventName=CreateSecurityGroup) || ($.eventName=DeleteSecurityGroup)}"
    disable_key_rotation   = "{($.eventSource=kms.amazonaws.com) && ($.eventName=DisableKeyRotation)}"
  }

  guardduty_central_rule_name = "${var.name_prefix}-guardduty-high-alerts"
  guardduty_central_rule_arn  = "arn:aws:events:${var.aws_region}:${var.account_id}:rule/${local.guardduty_central_rule_name}"
  guardduty_all_regions       = concat(var.guardduty_regions, var.guardduty_opt_in_regions)
}
