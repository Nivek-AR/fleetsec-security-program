mock_provider "aws" {}

override_resource {
  target = aws_kms_key.s3
  values = {
    arn    = "arn:aws:kms:us-east-1:111122223333:key/11111111-1111-1111-1111-111111111111"
    key_id = "11111111-1111-1111-1111-111111111111"
  }
}

override_resource {
  target = aws_kms_key.logs
  values = {
    arn    = "arn:aws:kms:us-east-1:111122223333:key/22222222-2222-2222-2222-222222222222"
    key_id = "22222222-2222-2222-2222-222222222222"
  }
}

override_resource {
  target = aws_kms_key.alerts
  values = {
    arn    = "arn:aws:kms:us-east-1:111122223333:key/88888888-8888-8888-8888-888888888888"
    key_id = "88888888-8888-8888-8888-888888888888"
  }
}

override_resource {
  target = aws_kms_key.ecs
  values = {
    arn    = "arn:aws:kms:us-east-1:111122223333:key/77777777-7777-7777-7777-777777777777"
    key_id = "77777777-7777-7777-7777-777777777777"
  }
}

override_resource {
  target = aws_iam_role.ecs_execution
  values = {
    arn = "arn:aws:iam::111122223333:role/fleetsec-staging-ecs-execution"
  }
}

override_resource {
  target = aws_iam_role.ecs_task
  values = {
    arn = "arn:aws:iam::111122223333:role/fleetsec-staging-ecs-task"
  }
}

override_resource {
  target = aws_kms_key.dynamodb
  values = {
    arn    = "arn:aws:kms:us-east-1:111122223333:key/66666666-6666-6666-6666-666666666666"
    key_id = "66666666-6666-6666-6666-666666666666"
  }
}

override_resource {
  target = aws_kms_key.ecr
  values = {
    arn    = "arn:aws:kms:us-east-1:111122223333:key/55555555-5555-5555-5555-555555555555"
    key_id = "55555555-5555-5555-5555-555555555555"
  }
}

override_resource {
  target = aws_kms_key.secrets
  values = {
    arn    = "arn:aws:kms:us-east-1:111122223333:key/44444444-4444-4444-4444-444444444444"
    key_id = "44444444-4444-4444-4444-444444444444"
  }
}

override_resource {
  target = aws_kms_key.rds
  values = {
    arn    = "arn:aws:kms:us-east-1:111122223333:key/33333333-3333-3333-3333-333333333333"
    key_id = "33333333-3333-3333-3333-333333333333"
  }
}

override_resource {
  target = aws_iam_role.rds_monitoring
  values = {
    arn = "arn:aws:iam::111122223333:role/fleetsec-staging-rds-monitoring"
  }
}

override_resource {
  target = aws_acm_certificate.viewer
  values = {
    arn = "arn:aws:acm:us-east-1:111122223333:certificate/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    domain_validation_options = [
      {
        domain_name           = "app.fleetsec.example.test"
        resource_record_name  = "_1111111111111111.app.fleetsec.example.test."
        resource_record_type  = "CNAME"
        resource_record_value = "_2222222222222222.acm-validations.aws."
      }
    ]
  }
}

override_resource {
  target = aws_acm_certificate.origin
  values = {
    arn = "arn:aws:acm:us-east-1:111122223333:certificate/bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
    domain_validation_options = [
      {
        domain_name           = "origin.fleetsec.example.test"
        resource_record_name  = "_3333333333333333.origin.fleetsec.example.test."
        resource_record_type  = "CNAME"
        resource_record_value = "_4444444444444444.acm-validations.aws."
      }
    ]
  }
}

override_resource {
  target = aws_lb.main
  values = {
    arn      = "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/fleetsec-staging-alb/1234567890abcdef"
    dns_name = "internal-fleetsec-staging-alb-1234567890.us-east-1.elb.amazonaws.com"
  }
}

override_resource {
  target = aws_lb_target_group.app
  values = {
    arn = "arn:aws:elasticloadbalancing:us-east-1:111122223333:targetgroup/fleetsec-staging-api/1234567890abcdef"
  }
}

override_resource {
  target = aws_db_instance.main
  values = {
    arn = "arn:aws:rds:us-east-1:111122223333:db:fleetsec-staging-pg"
    master_user_secret = [
      {
        kms_key_id    = "arn:aws:kms:us-east-1:111122223333:key/33333333-3333-3333-3333-333333333333"
        secret_arn    = "arn:aws:secretsmanager:us-east-1:111122223333:secret:fleetsec-staging-pg-master-AbCdEf"
        secret_status = "active"
      }
    ]
  }
}

override_resource {
  target = aws_cloudfront_distribution.main
  values = {
    domain_name    = "d111111abcdef8.cloudfront.net"
    hosted_zone_id = "Z2FDTNDATAQYW2"
  }
}

override_resource {
  target = aws_wafv2_web_acl.cloudfront
  values = {
    arn = "arn:aws:wafv2:us-east-1:111122223333:global/webacl/fleetsec-staging-cloudfront/11111111-1111-1111-1111-111111111111"
  }
}

override_resource {
  target = aws_wafv2_web_acl.alb
  values = {
    arn = "arn:aws:wafv2:us-east-1:111122223333:regional/webacl/fleetsec-staging-alb/22222222-2222-2222-2222-222222222222"
  }
}

override_resource {
  target = aws_wafv2_ip_set.geo_exceptions
  values = {
    arn = "arn:aws:wafv2:us-east-1:111122223333:global/ipset/fleetsec-staging-geo-exceptions/33333333-3333-3333-3333-333333333333"
  }
}

override_resource {
  target = aws_cloudwatch_log_group.waf_cloudfront
  values = {
    arn = "arn:aws:logs:us-east-1:111122223333:log-group:aws-waf-logs-fleetsec-staging-cloudfront"
  }
}

override_resource {
  target = aws_cloudwatch_log_group.waf_alb
  values = {
    arn = "arn:aws:logs:us-east-1:111122223333:log-group:aws-waf-logs-fleetsec-staging-alb"
  }
}

variables {
  aws_region                 = "us-east-1"
  account_id                 = "111122223333"
  name_prefix                = "fleetsec-staging"
  az_ids                     = ["use1-az1", "use1-az4"]
  object_lock_retention_days = 365
  flow_log_retention_days    = 365
  hosted_zone_id             = "Z0123456789ABCDEFGHIJ"
  viewer_domain_name         = "app.fleetsec.example.test"
  origin_domain_name         = "origin.fleetsec.example.test"
  cloudfront_prefix_list_id  = "pl-0a1b2c3d4e5f67890"
  security_alert_email       = "security-alerts@example.com"
  guardduty_regions = [
    "ap-northeast-1",
    "ap-northeast-2",
    "ap-northeast-3",
    "ap-south-1",
    "ap-southeast-1",
    "ap-southeast-2",
    "ca-central-1",
    "eu-central-1",
    "eu-north-1",
    "eu-west-1",
    "eu-west-2",
    "eu-west-3",
    "sa-east-1",
    "us-east-1",
    "us-east-2",
    "us-west-1",
    "us-west-2",
  ]
}

# ---- IAM password policy (14 / 90 / 24) -------------------------------------------------------

run "iam_password_policy" {
  command = apply

  assert {
    condition     = aws_iam_account_password_policy.main.minimum_password_length == 14
    error_message = "password minimum length must be 14"
  }
  assert {
    condition     = aws_iam_account_password_policy.main.max_password_age == 90
    error_message = "password max age must be 90 days"
  }
  assert {
    condition     = aws_iam_account_password_policy.main.password_reuse_prevention == 24
    error_message = "password reuse prevention must be 24"
  }
  assert {
    condition     = aws_iam_account_password_policy.main.allow_users_to_change_password == true
    error_message = "users must be allowed to change their password"
  }
}

# ---- S3 account and bucket public access blocks -----------------------------------------------

run "public_access_blocks" {
  command = apply

  assert {
    condition = (
      aws_s3_account_public_access_block.main.block_public_acls &&
      aws_s3_account_public_access_block.main.block_public_policy &&
      aws_s3_account_public_access_block.main.ignore_public_acls &&
      aws_s3_account_public_access_block.main.restrict_public_buckets
    )
    error_message = "account public access block must set all four flags"
  }
  assert {
    condition = (
      aws_s3_bucket_public_access_block.logs.block_public_acls &&
      aws_s3_bucket_public_access_block.logs.block_public_policy &&
      aws_s3_bucket_public_access_block.logs.ignore_public_acls &&
      aws_s3_bucket_public_access_block.logs.restrict_public_buckets
    )
    error_message = "logs bucket public access block must set all four flags"
  }
}

# ---- S3 logs bucket hardening -----------------------------------------------------------------

run "logs_bucket_hardening" {
  command = apply

  assert {
    condition     = aws_s3_bucket.logs.bucket == "fleetsec-staging-logs"
    error_message = "logs bucket name must be deterministic from name_prefix"
  }
  assert {
    condition     = aws_s3_bucket.logs.object_lock_enabled == true
    error_message = "logs bucket must be created with Object Lock enabled"
  }
  assert {
    condition     = one([for c in aws_s3_bucket_versioning.logs.versioning_configuration : c.status]) == "Enabled"
    error_message = "logs bucket versioning must be Enabled"
  }
  assert {
    condition     = one(flatten([for r in aws_s3_bucket_object_lock_configuration.logs.rule : [for d in r.default_retention : d.mode]])) == "COMPLIANCE"
    error_message = "Object Lock default retention must be COMPLIANCE"
  }
  assert {
    condition     = one(flatten([for r in aws_s3_bucket_object_lock_configuration.logs.rule : [for d in r.default_retention : d.days]])) == 365
    error_message = "Object Lock default retention must default to 365 days"
  }
  assert {
    condition     = one(flatten([for r in aws_s3_bucket_lifecycle_configuration.logs.rule : [for t in r.transition : t.days]])) == 180
    error_message = "lifecycle must transition to Glacier at 180 days"
  }
  assert {
    condition     = one(flatten([for r in aws_s3_bucket_lifecycle_configuration.logs.rule : [for t in r.transition : t.storage_class]])) == "GLACIER"
    error_message = "lifecycle storage class must be GLACIER"
  }
  assert {
    condition     = one([for r in aws_s3_bucket_lifecycle_configuration.logs.rule : r.status]) == "Enabled"
    error_message = "lifecycle rule must be Enabled"
  }
  assert {
    condition     = one(flatten([for r in aws_s3_bucket_server_side_encryption_configuration.logs.rule : [for d in r.apply_server_side_encryption_by_default : d.sse_algorithm]])) == "aws:kms"
    error_message = "logs bucket must use SSE-KMS"
  }
  assert {
    condition     = one([for r in aws_s3_bucket_server_side_encryption_configuration.logs.rule : r.bucket_key_enabled]) == false
    error_message = "bucket keys must stay disabled for vended log delivery key policies"
  }
  assert {
    condition     = one([for r in aws_s3_bucket_ownership_controls.logs.rule : r.object_ownership]) == "BucketOwnerEnforced"
    error_message = "logs bucket ownership must be BucketOwnerEnforced"
  }
}

run "object_lock_retention_is_a_validated_variable" {
  command = apply

  variables {
    object_lock_retention_days = 730
  }

  assert {
    condition     = one(flatten([for r in aws_s3_bucket_object_lock_configuration.logs.rule : [for d in r.default_retention : d.days]])) == 730
    error_message = "object lock retention must follow the variable"
  }
}

# ---- S3 bucket policy (TLS deny, CloudTrail, Flow Logs delivery) ------------------------------

run "logs_bucket_policy" {
  command = apply

  assert {
    condition = alltrue([
      for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement : s.Effect == "Deny"
      if s.Sid == "DenyInsecureTransport"
    ])
    error_message = "DenyInsecureTransport statement missing"
  }
  assert {
    condition = one([
      for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement : s.Condition.Bool["aws:SecureTransport"]
      if s.Sid == "DenyInsecureTransport"
    ]) == "false"
    error_message = "TLS deny must trigger when aws:SecureTransport is false"
  }
  assert {
    condition = one([
      for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement : s.Principal.Service
      if s.Sid == "AWSCloudTrailAclCheck"
    ]) == "cloudtrail.amazonaws.com"
    error_message = "CloudTrail ACL check principal mismatch"
  }
  assert {
    condition = one([
      for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement : s.Condition.StringEquals["aws:SourceArn"]
      if s.Sid == "AWSCloudTrailAclCheck"
    ]) == "arn:aws:cloudtrail:us-east-1:111122223333:trail/fleetsec-staging-trail"
    error_message = "CloudTrail ACL check must be scoped with the trail ARN"
  }
  assert {
    condition = one([
      for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement : s.Resource
      if s.Sid == "AWSCloudTrailWrite"
    ]) == "arn:aws:s3:::fleetsec-staging-logs/AWSLogs/111122223333/*"
    error_message = "CloudTrail write must be scoped to the account prefix"
  }
  assert {
    condition = one([
      for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement : s.Condition.StringEquals["aws:SourceArn"]
      if s.Sid == "AWSCloudTrailWrite"
    ]) == "arn:aws:cloudtrail:us-east-1:111122223333:trail/fleetsec-staging-trail"
    error_message = "CloudTrail write must be scoped with the trail ARN"
  }
  assert {
    condition = one([
      for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement : s.Principal.Service
      if s.Sid == "AWSLogDeliveryWrite"
    ]) == "delivery.logs.amazonaws.com"
    error_message = "Flow Logs delivery write principal mismatch"
  }
  assert {
    condition = one([
      for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement : s.Condition.StringEquals["aws:SourceAccount"]
      if s.Sid == "AWSLogDeliveryWrite"
    ]) == "111122223333"
    error_message = "Flow Logs delivery write must be scoped with aws:SourceAccount"
  }
  assert {
    condition = one([
      for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement : s.Condition.ArnLike["aws:SourceArn"]
      if s.Sid == "AWSLogDeliveryWrite"
    ]) == "arn:aws:logs:us-east-1:111122223333:*"
    error_message = "Flow Logs delivery write must be scoped with aws:SourceArn"
  }
}

# ---- KMS keys and key policies ----------------------------------------------------------------

run "kms_keys_rotate_annually" {
  command = apply

  assert {
    condition     = aws_kms_key.s3.enable_key_rotation == true
    error_message = "S3 CMK must enable key rotation"
  }
  assert {
    condition     = aws_kms_key.logs.enable_key_rotation == true
    error_message = "Logs CMK must enable key rotation"
  }
  assert {
    condition     = aws_kms_key.alerts.enable_key_rotation == true
    error_message = "Alerts CMK must enable key rotation"
  }
  assert {
    condition     = aws_kms_key.rds.enable_key_rotation == true
    error_message = "RDS CMK must enable key rotation"
  }
  assert {
    condition     = aws_kms_key.secrets.enable_key_rotation == true
    error_message = "Secrets CMK must enable key rotation"
  }
  assert {
    condition     = aws_kms_key.ecr.enable_key_rotation == true
    error_message = "ECR CMK must enable key rotation"
  }
  assert {
    condition     = aws_kms_key.dynamodb.enable_key_rotation == true
    error_message = "DynamoDB CMK must enable key rotation"
  }
  assert {
    condition     = aws_kms_key.ecs.enable_key_rotation == true
    error_message = "ECS CMK must enable key rotation"
  }
}

run "kms_key_policies_never_allow_aws_wildcard_principal" {
  command = apply

  assert {
    condition = alltrue(flatten([
      for key in [jsondecode(aws_kms_key.s3.policy), jsondecode(aws_kms_key.logs.policy), jsondecode(aws_kms_key.alerts.policy), jsondecode(aws_kms_key.rds.policy), jsondecode(aws_kms_key.secrets.policy), jsondecode(aws_kms_key.ecr.policy), jsondecode(aws_kms_key.dynamodb.policy), jsondecode(aws_kms_key.ecs.policy)] : [
        for s in key.Statement : (
          !can(s.Principal) ? true :
          try(s.Principal.AWS, null) == null ? true :
          s.Principal.AWS != "*"
        )
      ]
    ]))
    error_message = "key policy must not use Principal AWS *"
  }
  assert {
    condition = alltrue([
      for key in [jsondecode(aws_kms_key.s3.policy), jsondecode(aws_kms_key.logs.policy), jsondecode(aws_kms_key.alerts.policy), jsondecode(aws_kms_key.rds.policy), jsondecode(aws_kms_key.secrets.policy), jsondecode(aws_kms_key.ecr.policy), jsondecode(aws_kms_key.dynamodb.policy), jsondecode(aws_kms_key.ecs.policy)] : alltrue([
        for s in key.Statement : !(try(s.Principal == "*", false))
      ])
    ])
    error_message = "key policy must not use Principal *"
  }
}

run "kms_s3_key_policy_service_conditions" {
  command = apply

  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.s3.policy).Statement : s.Condition.StringEquals["aws:SourceArn"]
      if s.Sid == "AllowCloudTrailEncryptLogs"
    ]) == "arn:aws:cloudtrail:us-east-1:111122223333:trail/fleetsec-staging-trail"
    error_message = "CloudTrail encrypt statement must be scoped with the trail ARN"
  }
  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.s3.policy).Statement : s.Condition.StringLike["kms:EncryptionContext:aws:cloudtrail:arn"]
      if s.Sid == "AllowCloudTrailEncryptLogs"
    ]) == "arn:aws:cloudtrail:us-east-1:111122223333:trail/fleetsec-staging-trail"
    error_message = "CloudTrail encrypt statement must restrict the encryption context to the trail ARN"
  }
  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.s3.policy).Statement : s.Principal.Service
      if s.Sid == "AllowVendedLogsDeliveryToS3"
    ]) == "delivery.logs.amazonaws.com"
    error_message = "Flow Logs delivery key statement principal mismatch"
  }
  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.s3.policy).Statement : s.Condition.StringEquals["aws:SourceAccount"]
      if s.Sid == "AllowVendedLogsDeliveryToS3"
    ]) == "111122223333"
    error_message = "Flow Logs delivery key statement must be scoped with aws:SourceAccount"
  }
  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.s3.policy).Statement : s.Condition.ArnLike["aws:SourceArn"]
      if s.Sid == "AllowVendedLogsDeliveryToS3"
    ]) == "arn:aws:logs:us-east-1:111122223333:*"
    error_message = "Flow Logs delivery key statement must be scoped with aws:SourceArn"
  }
}

run "kms_s3_key_policy_cloudtrail_required_sections" {
  command = apply

  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.s3.policy).Statement : s.Action
      if s.Sid == "AllowCloudTrailDescribeKey"
    ]) == "kms:DescribeKey"
    error_message = "CloudTrail DescribeKey statement is required by the official key policy guide"
  }
  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.s3.policy).Statement : s.Principal.Service
      if s.Sid == "AllowCloudTrailDescribeKey"
    ]) == "cloudtrail.amazonaws.com"
    error_message = "CloudTrail DescribeKey principal must be cloudtrail.amazonaws.com"
  }
  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.s3.policy).Statement : s.Resource
      if s.Sid == "AllowCloudTrailDescribeKey"
    ]) == "*"
    error_message = "CloudTrail DescribeKey must use Resource \"*\" per the AWS KMS Developer Guide key policy semantics (Resource \"*\" means this KMS key)"
  }
  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.s3.policy).Statement : s.Condition.StringEquals["aws:SourceArn"]
      if s.Sid == "AllowCloudTrailDescribeKey"
    ]) == "arn:aws:cloudtrail:us-east-1:111122223333:trail/fleetsec-staging-trail"
    error_message = "CloudTrail DescribeKey must be scoped with the trail ARN"
  }
  assert {
    condition = length([
      for s in jsondecode(aws_kms_key.s3.policy).Statement : s
      if s.Sid == "AllowCloudTrailEncryptLogs" && s.Principal.Service == "cloudtrail.amazonaws.com"
    ]) == 1
    error_message = "CloudTrail encrypt statement is required by the official key policy guide"
  }
  assert {
    condition = length([
      for s in jsondecode(aws_kms_key.s3.policy).Statement : s
      if s.Sid == "AllowCloudTrailDecryptLogs" && s.Principal.Service == "cloudtrail.amazonaws.com"
    ]) == 1
    error_message = "CloudTrail decrypt statement is required by the official key policy guide"
  }
}

run "subnet_route_table_associations_match_layer" {
  command = apply

  assert {
    condition     = length(aws_route_table_association.app) == length(aws_subnet.app) && length(aws_route_table_association.data) == length(aws_subnet.data)
    error_message = "each app and data subnet must have exactly one explicit route table association"
  }
  assert {
    condition = alltrue([
      for i in range(length(aws_subnet.app)) :
      aws_route_table_association.app[i].subnet_id == aws_subnet.app[i].id &&
      aws_route_table_association.app[i].route_table_id == aws_route_table.app.id
    ])
    error_message = "each app subnet must be associated with the app route table"
  }
  assert {
    condition = alltrue([
      for i in range(length(aws_subnet.data)) :
      aws_route_table_association.data[i].subnet_id == aws_subnet.data[i].id &&
      aws_route_table_association.data[i].route_table_id == aws_route_table.data.id
    ])
    error_message = "each data subnet must be associated with the data route table"
  }
}

run "app_and_data_route_tables_have_no_routes" {
  command = apply

  assert {
    condition     = try(length(aws_route_table.app.route), 0) == 0
    error_message = "app route table must not have explicit routes"
  }
  assert {
    condition     = try(length(aws_route_table.data.route), 0) == 0
    error_message = "data route table must not have explicit routes"
  }
  assert {
    condition     = aws_route.public_internet.route_table_id == aws_route_table.public.id
    error_message = "the only internet route must target the public route table"
  }
}

run "kms_logs_key_policy_cloudwatch_conditions" {
  command = apply

  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.logs.policy).Statement : s.Principal.Service
      if s.Sid == "AllowCloudWatchLogsService"
    ]) == "logs.us-east-1.amazonaws.com"
    error_message = "CloudWatch Logs key statement principal mismatch"
  }
  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.logs.policy).Statement : s.Condition.ArnEquals["kms:EncryptionContext:aws:logs:arn"]
      if s.Sid == "AllowCloudWatchLogsService"
    ]) == "arn:aws:logs:us-east-1:111122223333:log-group:/fleetsec-staging/vpc-flow-logs"
    error_message = "CloudWatch Logs key statement must restrict the encryption context to the Flow Logs log group"
  }
  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.logs.policy).Statement : s.Condition.StringEquals["kms:ViaService"]
      if s.Sid == "AllowFlowLogsRole"
    ]) == "logs.us-east-1.amazonaws.com"
    error_message = "Flow Logs role key statement must require kms:ViaService for CloudWatch Logs"
  }
  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.logs.policy).Statement : s.Principal.AWS
      if s.Sid == "AllowFlowLogsRole"
    ]) == "arn:aws:iam::111122223333:role/fleetsec-staging-vpc-flow-logs"
    error_message = "Flow Logs role key statement must name the Flow Logs role ARN"
  }
}

# ---- VPC layout, routing, default SG, data NACL -----------------------------------------------

run "vpc_three_tiers_in_two_azs" {
  command = apply

  assert {
    condition     = length(aws_subnet.public) == 2 && length(aws_subnet.app) == 2 && length(aws_subnet.data) == 2
    error_message = "each tier must have one subnet per AZ (2 AZs by default)"
  }
  assert {
    condition     = aws_subnet.public[0].availability_zone_id == "use1-az1" && aws_subnet.public[1].availability_zone_id == "use1-az4"
    error_message = "subnets must use the AZ IDs from the variable"
  }
  assert {
    condition     = aws_subnet.data[0].availability_zone_id == "use1-az1" && aws_subnet.app[1].availability_zone_id == "use1-az4"
    error_message = "app and data subnets must follow the same AZ IDs"
  }
  assert {
    condition     = aws_subnet.public[0].map_public_ip_on_launch == false
    error_message = "public subnets must not auto-assign public IPs"
  }
  assert {
    condition     = aws_route.public_internet.gateway_id == aws_internet_gateway.main.id
    error_message = "public route must target the internet gateway"
  }
  assert {
    condition     = aws_route_table.app.tags["Tier"] == "app" && aws_route_table.data.tags["Tier"] == "data"
    error_message = "app and data route tables must be tagged by tier"
  }
}

run "default_security_group_and_data_nacl_have_no_rules" {
  command = apply

  assert {
    condition     = aws_default_security_group.default.vpc_id == aws_vpc.main.id
    error_message = "default security group must be the VPC default security group"
  }
  assert {
    condition     = length(aws_default_security_group.default.ingress) == 0 && length(aws_default_security_group.default.egress) == 0
    error_message = "default security group must have no ingress or egress rules"
  }
  assert {
    condition     = length(aws_network_acl.data.ingress) == 0 && length(aws_network_acl.data.egress) == 0
    error_message = "data NACL must deny all ingress and egress (no rules)"
  }
  assert {
    condition = length(aws_network_acl.data.subnet_ids) == length(aws_subnet.data) && alltrue([
      for s in aws_subnet.data : contains(aws_network_acl.data.subnet_ids, s.id)
    ])
    error_message = "data NACL must be associated exactly with the data subnet IDs"
  }
  assert {
    condition     = aws_network_acl.data.tags["Tier"] == "data"
    error_message = "data NACL must carry the data tier tag"
  }
}

# ---- Flow Logs (CloudWatch Logs + S3) ---------------------------------------------------------

run "flow_logs_delivery" {
  command = apply

  assert {
    condition     = aws_flow_log.cloudwatch.log_destination_type == "cloud-watch-logs"
    error_message = "cloudwatch flow log destination type mismatch"
  }
  assert {
    condition     = aws_flow_log.cloudwatch.log_destination == "arn:aws:logs:us-east-1:111122223333:log-group:/fleetsec-staging/vpc-flow-logs"
    error_message = "cloudwatch flow log destination must be the log group ARN"
  }
  assert {
    condition     = aws_flow_log.cloudwatch.iam_role_arn == "arn:aws:iam::111122223333:role/fleetsec-staging-vpc-flow-logs"
    error_message = "cloudwatch flow log must use the Flow Logs role ARN"
  }
  assert {
    condition     = aws_flow_log.cloudwatch.traffic_type == "ALL"
    error_message = "flow logs must capture ALL traffic"
  }
  assert {
    condition     = aws_flow_log.s3.log_destination_type == "s3"
    error_message = "s3 flow log destination type mismatch"
  }
  assert {
    condition     = aws_flow_log.s3.log_destination == "arn:aws:s3:::fleetsec-staging-logs"
    error_message = "s3 flow log destination must be the logs bucket ARN"
  }
  assert {
    condition     = aws_cloudwatch_log_group.flow_logs.name == "/fleetsec-staging/vpc-flow-logs"
    error_message = "flow logs log group name mismatch"
  }
  assert {
    condition     = aws_cloudwatch_log_group.flow_logs.retention_in_days == 365
    error_message = "flow logs log group retention must be defined (365 days default)"
  }
  assert {
    condition     = aws_cloudwatch_log_group.flow_logs.kms_key_id != null
    error_message = "flow logs log group must be encrypted with a CMK"
  }
}

run "flow_logs_role_trust_and_policy" {
  command = apply

  assert {
    condition = one([
      for s in jsondecode(aws_iam_role.flow_logs.assume_role_policy).Statement : s.Principal.Service
    ]) == "vpc-flow-logs.amazonaws.com"
    error_message = "Flow Logs role trust principal mismatch"
  }
  assert {
    condition = one([
      for s in jsondecode(aws_iam_role.flow_logs.assume_role_policy).Statement : s.Condition.StringEquals["aws:SourceAccount"]
    ]) == "111122223333"
    error_message = "Flow Logs trust policy must be scoped with aws:SourceAccount"
  }
  assert {
    condition = one([
      for s in jsondecode(aws_iam_role.flow_logs.assume_role_policy).Statement : s.Condition.ArnLike["aws:SourceArn"]
    ]) == "arn:aws:ec2:us-east-1:111122223333:vpc-flow-log/*"
    error_message = "Flow Logs trust policy must be scoped with the documented flow log ARN wildcard"
  }
  assert {
    condition = one([
      for s in jsondecode(aws_iam_role_policy.flow_logs.policy).Statement : s.Resource
      if s.Sid == "AllowDescribeLogGroups"
    ]) == "*"
    error_message = "logs:DescribeLogGroups must be the only wildcard resource"
  }
  assert {
    condition = contains(flatten([
      for s in jsondecode(aws_iam_role_policy.flow_logs.policy).Statement : s.Resource
      if s.Sid == "AllowLogStreamWrites"
    ]), "arn:aws:logs:us-east-1:111122223333:log-group:/fleetsec-staging/vpc-flow-logs:*")
    error_message = "log stream writes must be scoped to the Flow Logs log group"
  }
}

# ---- CloudTrail -------------------------------------------------------------------------------

run "cloudtrail_configuration" {
  command = apply

  assert {
    condition     = aws_cloudtrail.main.is_multi_region_trail == true
    error_message = "CloudTrail must be multi-region"
  }
  assert {
    condition     = aws_cloudtrail.main.enable_log_file_validation == true
    error_message = "CloudTrail must enable log file validation"
  }
  assert {
    condition     = aws_cloudtrail.main.s3_bucket_name == "fleetsec-staging-logs"
    error_message = "CloudTrail must deliver to the Object Lock logs bucket"
  }
  assert {
    condition     = aws_cloudtrail.main.name == "fleetsec-staging-trail"
    error_message = "CloudTrail trail name mismatch"
  }
  assert {
    condition     = aws_cloudtrail.main.kms_key_id != null
    error_message = "CloudTrail must be encrypted with a CMK"
  }
}

# ---- Variable validations ---------------------------------------------------------------------

run "rejects_use1_az3" {
  command = plan

  variables {
    az_ids = ["use1-az1", "use1-az3"]
  }

  expect_failures = [var.az_ids]
}

run "requires_at_least_two_azs" {
  command = plan

  variables {
    az_ids = ["use1-az1"]
  }

  expect_failures = [var.az_ids]
}

run "rejects_duplicate_azs" {
  command = plan

  variables {
    az_ids = ["use1-az1", "use1-az1"]
  }

  expect_failures = [var.az_ids]
}

run "rejects_non_us_east_1_region" {
  command = plan

  variables {
    aws_region = "us-west-2"
  }

  expect_failures = [var.aws_region]
}

run "rejects_invalid_account_id" {
  command = plan

  variables {
    account_id = "12345"
  }

  expect_failures = [var.account_id]
}

run "rejects_zero_object_lock_retention" {
  command = plan

  variables {
    object_lock_retention_days = 0
  }

  expect_failures = [var.object_lock_retention_days]
}

run "rejects_invalid_flow_log_retention" {
  command = plan

  variables {
    flow_log_retention_days = 42
  }

  expect_failures = [var.flow_log_retention_days]
}

# ---- RDS PostgreSQL, master secret rotation and Database Insights -----------------------------

run "rds_parameter_group_postgres18" {
  command = apply

  assert {
    condition     = aws_db_parameter_group.postgres18.family == "postgres18"
    error_message = "RDS parameter group must use the postgres18 family"
  }
  assert {
    condition = alltrue([
      for p in [
        { name = "rds.force_ssl", value = "1" },
        { name = "log_connections", value = "1" },
        { name = "log_statement", value = "ddl" },
        ] : anytrue([
          for actual in aws_db_parameter_group.postgres18.parameter : actual.name == p.name && actual.value == p.value
      ])
    ])
    error_message = "parameter group must set rds.force_ssl=1, log_connections=1 and log_statement=ddl"
  }
  assert {
    condition     = length(aws_db_parameter_group.postgres18.parameter) == 3
    error_message = "parameter group must declare exactly the three required parameters"
  }
}

run "rds_subnet_group_uses_only_data_subnets" {
  command = apply

  assert {
    condition = (
      length(aws_db_subnet_group.data.subnet_ids) == length(aws_subnet.data) &&
      alltrue([for id in aws_db_subnet_group.data.subnet_ids : contains(aws_subnet.data[*].id, id)])
    )
    error_message = "RDS subnet group must contain only the data tier subnets"
  }
}

run "rds_security_group_has_no_rules" {
  command = apply

  assert {
    condition     = length(aws_security_group.rds.ingress) == 0
    error_message = "RDS security group must have no ingress rules"
  }
  assert {
    condition     = length(aws_security_group.rds.egress) == 0
    error_message = "RDS security group must have no egress rules"
  }
}

run "rds_instance_controls" {
  command = apply

  assert {
    condition     = aws_db_instance.main.engine == "postgres" && aws_db_instance.main.engine_version == "18.7"
    error_message = "RDS engine must be PostgreSQL 18.7"
  }
  assert {
    condition     = aws_db_instance.main.instance_class == "db.m9g.large"
    error_message = "RDS instance class must be db.m9g.large (documented for PostgreSQL 18 and Multi-AZ)"
  }
  assert {
    condition     = aws_db_instance.main.multi_az == true
    error_message = "RDS must be Multi-AZ"
  }
  assert {
    condition     = aws_db_instance.main.publicly_accessible == false
    error_message = "RDS must not be publicly accessible"
  }
  assert {
    condition     = aws_db_instance.main.storage_encrypted == true && aws_db_instance.main.kms_key_id == aws_kms_key.rds.arn
    error_message = "RDS storage must be encrypted with the RDS CMK"
  }
  assert {
    condition     = aws_db_instance.main.backup_retention_period == 7
    error_message = "RDS backups must be retained for 7 days"
  }
  assert {
    condition     = aws_db_instance.main.deletion_protection == true && aws_db_instance.main.skip_final_snapshot == false
    error_message = "RDS must enable deletion protection and take a final snapshot"
  }
  assert {
    condition     = aws_db_instance.main.final_snapshot_identifier == "fleetsec-staging-pg-final"
    error_message = "RDS final snapshot identifier mismatch"
  }
  assert {
    condition     = aws_db_instance.main.manage_master_user_password == true && aws_db_instance.main.master_user_secret_kms_key_id == aws_kms_key.rds.arn
    error_message = "RDS must manage the master user password with the RDS CMK"
  }
  assert {
    condition     = aws_db_instance.main.db_subnet_group_name == aws_db_subnet_group.data.name
    error_message = "RDS must use the data subnet group"
  }
  assert {
    condition     = aws_db_instance.main.parameter_group_name == aws_db_parameter_group.postgres18.name
    error_message = "RDS must use the postgres18 parameter group"
  }
  assert {
    condition = (
      length(aws_db_instance.main.vpc_security_group_ids) == 1 &&
      contains(aws_db_instance.main.vpc_security_group_ids, aws_security_group.rds.id)
    )
    error_message = "RDS must use only the RDS security group"
  }
  assert {
    condition = (
      aws_db_instance.main.database_insights_mode == "standard" &&
      aws_db_instance.main.performance_insights_enabled == true &&
      aws_db_instance.main.performance_insights_kms_key_id == aws_kms_key.rds.arn &&
      aws_db_instance.main.performance_insights_retention_period == 7
    )
    error_message = "RDS Database Insights Standard requires Performance Insights enabled, encrypted with the RDS CMK, 7-day retention"
  }
  assert {
    condition     = aws_db_instance.main.iam_database_authentication_enabled == true
    error_message = "RDS IAM database authentication must be enabled (Checkov CKV_AWS_161)"
  }
  assert {
    condition     = contains(aws_db_instance.main.enabled_cloudwatch_logs_exports, "postgresql")
    error_message = "RDS must export the postgresql logs"
  }
  assert {
    condition     = aws_db_instance.main.monitoring_interval == 60 && aws_db_instance.main.monitoring_role_arn == aws_iam_role.rds_monitoring.arn
    error_message = "RDS enhanced monitoring must be enabled with the monitoring role"
  }
  assert {
    condition     = aws_db_instance.main.auto_minor_version_upgrade == true
    error_message = "RDS must enable automatic minor version upgrades"
  }
  assert {
    condition     = aws_db_instance.main.ca_cert_identifier == "rds-ca-rsa2048-g1"
    error_message = "RDS must use a modern CA certificate"
  }
}

run "rds_master_secret_rotation" {
  command = apply

  assert {
    condition     = aws_secretsmanager_secret_rotation.rds_master.rotation_rules[0].automatically_after_days == 30
    error_message = "RDS master secret rotation must be 30 days"
  }
  assert {
    condition     = aws_secretsmanager_secret_rotation.rds_master.rotation_lambda_arn == null
    error_message = "RDS master secret rotation must not use a rotation Lambda"
  }
}

run "rds_log_group_and_monitoring_role" {
  command = apply

  assert {
    condition     = aws_cloudwatch_log_group.rds_postgresql.name == "/aws/rds/instance/fleetsec-staging-pg/postgresql"
    error_message = "RDS log group name mismatch"
  }
  assert {
    condition     = aws_cloudwatch_log_group.rds_postgresql.kms_key_id == aws_kms_key.logs.arn
    error_message = "RDS log group must be encrypted with the logs CMK"
  }
  assert {
    condition     = aws_cloudwatch_log_group.rds_postgresql.retention_in_days == 365
    error_message = "RDS log group retention must be 365 days"
  }
  assert {
    condition     = length(jsondecode(aws_iam_role.rds_monitoring.assume_role_policy).Statement) == 1
    error_message = "RDS monitoring role trust policy must contain exactly one statement"
  }
  assert {
    condition = (
      jsondecode(aws_iam_role.rds_monitoring.assume_role_policy).Statement[0].Effect == "Allow" &&
      jsondecode(aws_iam_role.rds_monitoring.assume_role_policy).Statement[0].Action == "sts:AssumeRole" &&
      toset(keys(jsondecode(aws_iam_role.rds_monitoring.assume_role_policy).Statement[0].Principal)) == toset(["Service"]) &&
      jsondecode(aws_iam_role.rds_monitoring.assume_role_policy).Statement[0].Principal.Service == "monitoring.rds.amazonaws.com"
    )
    error_message = "RDS monitoring role must trust only the monitoring.rds.amazonaws.com service principal for sts:AssumeRole"
  }
  assert {
    condition = (
      toset(keys(jsondecode(aws_iam_role.rds_monitoring.assume_role_policy).Statement[0].Condition)) == toset(["ArnEquals", "StringEquals"]) &&
      toset(keys(jsondecode(aws_iam_role.rds_monitoring.assume_role_policy).Statement[0].Condition.StringEquals)) == toset(["aws:SourceAccount"]) &&
      jsondecode(aws_iam_role.rds_monitoring.assume_role_policy).Statement[0].Condition.StringEquals["aws:SourceAccount"] == "111122223333" &&
      toset(keys(jsondecode(aws_iam_role.rds_monitoring.assume_role_policy).Statement[0].Condition.ArnEquals)) == toset(["aws:SourceArn"]) &&
      jsondecode(aws_iam_role.rds_monitoring.assume_role_policy).Statement[0].Condition.ArnEquals["aws:SourceArn"] == "arn:aws:rds:us-east-1:111122223333:db:fleetsec-staging-pg"
    )
    error_message = "RDS monitoring trust must use StringEquals aws:SourceAccount and ArnEquals aws:SourceArn with the exact account and full DB instance ARN"
  }
  assert {
    condition     = aws_iam_role_policy_attachment.rds_monitoring.policy_arn == "arn:aws:iam::aws:policy/service-role/AmazonRDSEnhancedMonitoringRole"
    error_message = "RDS monitoring role must attach AmazonRDSEnhancedMonitoringRole"
  }
}

run "logs_key_policy_rds_log_group_context" {
  command = apply

  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.logs.policy).Statement : s.Condition.ArnEquals["kms:EncryptionContext:aws:logs:arn"]
      if s.Sid == "AllowCloudWatchLogsRds"
    ]) == "arn:aws:logs:us-east-1:111122223333:log-group:/aws/rds/instance/fleetsec-staging-pg/postgresql"
    error_message = "logs CMK must allow the RDS log group encryption context only"
  }
  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.logs.policy).Statement : s.Principal.Service
      if s.Sid == "AllowCloudWatchLogsRds"
    ]) == "logs.us-east-1.amazonaws.com"
    error_message = "RDS log group statement must use the CloudWatch Logs service principal"
  }
}

run "rds_key_policy_conditions" {
  command = apply

  assert {
    condition     = length(jsondecode(aws_kms_key.rds.policy).Statement) == 1
    error_message = "RDS CMK key policy must only contain the root administration statement that delegates to IAM"
  }
  assert {
    condition = (
      one([for s in jsondecode(aws_kms_key.rds.policy).Statement : s.Sid if s.Sid == "KeyAdministration4b"]) == "KeyAdministration4b" &&
      one([for s in jsondecode(aws_kms_key.rds.policy).Statement : s.Principal.AWS if s.Sid == "KeyAdministration4b"]) == "arn:aws:iam::111122223333:root" &&
      one([for s in jsondecode(aws_kms_key.rds.policy).Statement : s.Action if s.Sid == "KeyAdministration4b"]) == "kms:*" &&
      one([for s in jsondecode(aws_kms_key.rds.policy).Statement : s.Resource if s.Sid == "KeyAdministration4b"]) == "*" &&
      one([for s in jsondecode(aws_kms_key.rds.policy).Statement : s.Effect if s.Sid == "KeyAdministration4b"]) == "Allow"
    )
    error_message = "RDS CMK key administration must stay with the account root kms:* default delegation"
  }
}

# ---- Application secrets ---------------------------------------------------------------------

run "app_secrets_model" {
  command = apply

  assert {
    condition     = aws_secretsmanager_secret.jwt_signing_key.name == "fleetsec-staging-jwt-signing-key"
    error_message = "JWT signing key secret name mismatch"
  }
  assert {
    condition     = aws_secretsmanager_secret.auth_account_hmac_key.name == "fleetsec-staging-auth-account-hmac-key"
    error_message = "Account HMAC key secret name mismatch"
  }
  assert {
    condition     = aws_secretsmanager_secret.jwt_signing_key.kms_key_id == aws_kms_key.secrets.arn
    error_message = "JWT signing key secret must be encrypted with the secrets CMK"
  }
  assert {
    condition     = aws_secretsmanager_secret.auth_account_hmac_key.kms_key_id == aws_kms_key.secrets.arn
    error_message = "Account HMAC key secret must be encrypted with the secrets CMK"
  }
  assert {
    condition     = aws_secretsmanager_secret.fleetpay_api_key.name == "fleetsec-staging-fleetpay-api-key"
    error_message = "FleetPay secret name mismatch"
  }
  assert {
    condition     = aws_secretsmanager_secret.fleetpay_api_key.kms_key_id == aws_kms_key.secrets.arn
    error_message = "FleetPay secret must be encrypted with the secrets CMK"
  }
  assert {
    condition     = strcontains(aws_secretsmanager_secret.jwt_signing_key.description, "Value loaded out of band") && strcontains(aws_secretsmanager_secret.auth_account_hmac_key.description, "Value loaded out of band") && strcontains(aws_secretsmanager_secret.fleetpay_api_key.description, "Value loaded out of band")
    error_message = "app secrets must document that the value is loaded out of band"
  }
}

run "secrets_key_policy_conditions" {
  command = apply

  assert {
    condition     = length(jsondecode(aws_kms_key.secrets.policy).Statement) == 1
    error_message = "secrets CMK key policy must only contain the root administration statement that delegates to IAM"
  }
  assert {
    condition = (
      one([for s in jsondecode(aws_kms_key.secrets.policy).Statement : s.Sid if s.Sid == "KeyAdministration4b"]) == "KeyAdministration4b" &&
      one([for s in jsondecode(aws_kms_key.secrets.policy).Statement : s.Principal.AWS if s.Sid == "KeyAdministration4b"]) == "arn:aws:iam::111122223333:root" &&
      one([for s in jsondecode(aws_kms_key.secrets.policy).Statement : s.Action if s.Sid == "KeyAdministration4b"]) == "kms:*" &&
      one([for s in jsondecode(aws_kms_key.secrets.policy).Statement : s.Resource if s.Sid == "KeyAdministration4b"]) == "*"
    )
    error_message = "secrets CMK key administration must stay with the account root kms:* default delegation"
  }
}

# ---- ECR repository --------------------------------------------------------------------------

run "ecr_repository_controls" {
  command = apply

  assert {
    condition     = aws_ecr_repository.api.name == "fleetsec-staging-api"
    error_message = "ECR repository name mismatch"
  }
  assert {
    condition     = aws_ecr_repository.api.image_tag_mutability == "IMMUTABLE"
    error_message = "ECR repository tags must be immutable"
  }
  assert {
    condition     = aws_ecr_repository.api.image_scanning_configuration[0].scan_on_push == true
    error_message = "ECR repository must scan images on push"
  }
  assert {
    condition     = aws_ecr_repository.api.encryption_configuration[0].encryption_type == "KMS"
    error_message = "ECR repository must use KMS encryption"
  }
  assert {
    condition     = aws_ecr_repository.api.encryption_configuration[0].kms_key == aws_kms_key.ecr.arn
    error_message = "ECR repository must be encrypted with the ECR CMK"
  }
  assert {
    condition     = aws_ecr_repository.api.force_delete == false
    error_message = "ECR repository must not force delete images"
  }
}

run "ecr_key_policy_conditions" {
  command = apply

  assert {
    condition     = length(jsondecode(aws_kms_key.ecr.policy).Statement) == 1
    error_message = "ECR CMK key policy must only contain the root administration statement that delegates to IAM"
  }
  assert {
    condition = (
      one([for s in jsondecode(aws_kms_key.ecr.policy).Statement : s.Sid if s.Sid == "KeyAdministration4b"]) == "KeyAdministration4b" &&
      one([for s in jsondecode(aws_kms_key.ecr.policy).Statement : s.Principal.AWS if s.Sid == "KeyAdministration4b"]) == "arn:aws:iam::111122223333:root" &&
      one([for s in jsondecode(aws_kms_key.ecr.policy).Statement : s.Action if s.Sid == "KeyAdministration4b"]) == "kms:*" &&
      one([for s in jsondecode(aws_kms_key.ecr.policy).Statement : s.Resource if s.Sid == "KeyAdministration4b"]) == "*"
    )
    error_message = "ECR CMK key administration must stay with the account root kms:* default delegation"
  }
}

# ---- DynamoDB rate limit table ---------------------------------------------------------------

run "dynamodb_rate_limit_table" {
  command = apply

  assert {
    condition     = aws_dynamodb_table.rate_limits.name == "fleetsec-staging-rate-limits"
    error_message = "DynamoDB table name mismatch"
  }
  assert {
    condition     = aws_dynamodb_table.rate_limits.billing_mode == "PAY_PER_REQUEST"
    error_message = "DynamoDB table must use PAY_PER_REQUEST"
  }
  assert {
    condition     = aws_dynamodb_table.rate_limits.hash_key == "pk"
    error_message = "DynamoDB table hash key must be pk"
  }
  assert {
    condition = (
      length(aws_dynamodb_table.rate_limits.attribute) == 1 &&
      alltrue([
        for a in aws_dynamodb_table.rate_limits.attribute : a.name == "pk" && a.type == "S"
      ])
    )
    error_message = "DynamoDB table must declare only the pk String attribute"
  }
  assert {
    condition = alltrue([
      for t in aws_dynamodb_table.rate_limits.ttl : t.attribute_name == "ttl" && t.enabled == true
    ])
    error_message = "DynamoDB table must enable TTL on the ttl attribute"
  }
  assert {
    condition = alltrue([
      for p in aws_dynamodb_table.rate_limits.point_in_time_recovery : p.enabled == true
    ])
    error_message = "DynamoDB table must enable point-in-time recovery"
  }
  assert {
    condition = alltrue([
      for e in aws_dynamodb_table.rate_limits.server_side_encryption :
      e.enabled == true && e.kms_key_arn == aws_kms_key.dynamodb.arn
    ])
    error_message = "DynamoDB table must be encrypted with the DynamoDB CMK"
  }
  assert {
    condition     = aws_dynamodb_table.rate_limits.deletion_protection_enabled == true
    error_message = "DynamoDB table must enable deletion protection"
  }
}

run "dynamodb_key_policy_conditions" {
  command = apply

  assert {
    condition     = toset([for s in jsondecode(aws_kms_key.dynamodb.policy).Statement : s.Sid]) == toset(["KeyAdministration4b", "AllowTaskRoleTableUse"])
    error_message = "DynamoDB CMK key policy must contain only root administration and the task role table-use statement"
  }
  assert {
    condition = (
      one([for s in jsondecode(aws_kms_key.dynamodb.policy).Statement : s.Principal.AWS if s.Sid == "KeyAdministration4b"]) == "arn:aws:iam::111122223333:root" &&
      one([for s in jsondecode(aws_kms_key.dynamodb.policy).Statement : s.Action if s.Sid == "KeyAdministration4b"]) == "kms:*" &&
      one([for s in jsondecode(aws_kms_key.dynamodb.policy).Statement : s.Resource if s.Sid == "KeyAdministration4b"]) == "*"
    )
    error_message = "DynamoDB CMK key administration must stay with the account root kms:* default delegation"
  }
  assert {
    condition = (
      one([for s in jsondecode(aws_kms_key.dynamodb.policy).Statement : s.Effect if s.Sid == "AllowTaskRoleTableUse"]) == "Allow" &&
      one([for s in jsondecode(aws_kms_key.dynamodb.policy).Statement : s.Principal.AWS if s.Sid == "AllowTaskRoleTableUse"]) == "arn:aws:iam::111122223333:role/fleetsec-staging-ecs-task" &&
      toset(keys(one([for s in jsondecode(aws_kms_key.dynamodb.policy).Statement : s.Principal if s.Sid == "AllowTaskRoleTableUse"]))) == toset(["AWS"]) &&
      one([for s in jsondecode(aws_kms_key.dynamodb.policy).Statement : s.Action if s.Sid == "AllowTaskRoleTableUse"]) == ["kms:Decrypt"] &&
      one([for s in jsondecode(aws_kms_key.dynamodb.policy).Statement : s.Resource if s.Sid == "AllowTaskRoleTableUse"]) == "*"
    )
    error_message = "DynamoDB CMK AllowTaskRoleTableUse must be restricted to the task role with only kms:Decrypt"
  }
  assert {
    condition = (
      toset(keys(one([for s in jsondecode(aws_kms_key.dynamodb.policy).Statement : s.Condition if s.Sid == "AllowTaskRoleTableUse"]))) == toset(["StringEquals"]) &&
      toset(keys(one([for s in jsondecode(aws_kms_key.dynamodb.policy).Statement : s.Condition.StringEquals if s.Sid == "AllowTaskRoleTableUse"]))) == toset(["kms:ViaService", "kms:EncryptionContext:aws:dynamodb:tableName", "kms:EncryptionContext:aws:dynamodb:subscriberId"]) &&
      one([for s in jsondecode(aws_kms_key.dynamodb.policy).Statement : s.Condition.StringEquals["kms:ViaService"] if s.Sid == "AllowTaskRoleTableUse"]) == "dynamodb.us-east-1.amazonaws.com" &&
      one([for s in jsondecode(aws_kms_key.dynamodb.policy).Statement : s.Condition.StringEquals["kms:EncryptionContext:aws:dynamodb:tableName"] if s.Sid == "AllowTaskRoleTableUse"]) == "fleetsec-staging-rate-limits" &&
      one([for s in jsondecode(aws_kms_key.dynamodb.policy).Statement : s.Condition.StringEquals["kms:EncryptionContext:aws:dynamodb:subscriberId"] if s.Sid == "AllowTaskRoleTableUse"]) == "111122223333"
    )
    error_message = "DynamoDB CMK AllowTaskRoleTableUse must use StringEquals with kms:ViaService dynamodb and the exact tableName and subscriberId encryption context"
  }
}

# ---- Private VPC endpoints and security group rules -----------------------------------------

run "vpc_interface_endpoints" {
  command = apply

  assert {
    condition = alltrue([
      for ep in [
        aws_vpc_endpoint.ecr_api,
        aws_vpc_endpoint.ecr_dkr,
        aws_vpc_endpoint.logs,
        aws_vpc_endpoint.secretsmanager,
      ] :
      ep.vpc_endpoint_type == "Interface" &&
      ep.private_dns_enabled == true &&
      length(ep.subnet_ids) == length(aws_subnet.app) &&
      alltrue([for id in ep.subnet_ids : contains(aws_subnet.app[*].id, id)]) &&
      length(ep.security_group_ids) == 1 &&
      contains(ep.security_group_ids, aws_security_group.endpoints.id)
    ])
    error_message = "interface endpoints must use private DNS, app subnets and the endpoints security group"
  }
  assert {
    condition     = aws_vpc_endpoint.ecr_api.service_name == "com.amazonaws.us-east-1.ecr.api"
    error_message = "ecr.api endpoint service name mismatch"
  }
  assert {
    condition     = aws_vpc_endpoint.ecr_dkr.service_name == "com.amazonaws.us-east-1.ecr.dkr"
    error_message = "ecr.dkr endpoint service name mismatch"
  }
  assert {
    condition     = aws_vpc_endpoint.logs.service_name == "com.amazonaws.us-east-1.logs"
    error_message = "logs endpoint service name mismatch"
  }
  assert {
    condition     = aws_vpc_endpoint.secretsmanager.service_name == "com.amazonaws.us-east-1.secretsmanager"
    error_message = "secretsmanager endpoint service name mismatch"
  }
}

run "vpc_gateway_endpoints_app_tables_only" {
  command = apply

  assert {
    condition = alltrue([
      for ep in [aws_vpc_endpoint.s3, aws_vpc_endpoint.dynamodb] :
      ep.vpc_endpoint_type == "Gateway" &&
      length(ep.route_table_ids) == 1 &&
      contains(ep.route_table_ids, aws_route_table.app.id) &&
      !contains(ep.route_table_ids, aws_route_table.public.id) &&
      !contains(ep.route_table_ids, aws_route_table.data.id)
    ])
    error_message = "gateway endpoints must be associated only with the app route table"
  }
  assert {
    condition     = aws_vpc_endpoint.s3.service_name == "com.amazonaws.us-east-1.s3"
    error_message = "s3 gateway endpoint service name mismatch"
  }
  assert {
    condition     = aws_vpc_endpoint.dynamodb.service_name == "com.amazonaws.us-east-1.dynamodb"
    error_message = "dynamodb gateway endpoint service name mismatch"
  }
}

run "security_group_rules_scoped_to_sg_and_gateway_prefix_lists" {
  command = apply

  assert {
    condition = (
      aws_vpc_security_group_ingress_rule.endpoints_https_from_tasks.security_group_id == aws_security_group.endpoints.id &&
      aws_vpc_security_group_ingress_rule.endpoints_https_from_tasks.from_port == 443 &&
      aws_vpc_security_group_ingress_rule.endpoints_https_from_tasks.to_port == 443 &&
      aws_vpc_security_group_ingress_rule.endpoints_https_from_tasks.ip_protocol == "tcp" &&
      aws_vpc_security_group_ingress_rule.endpoints_https_from_tasks.prefix_list_id == null
    )
    error_message = "endpoints security group must receive HTTPS 443 only through the separate rule (no inline ingress or egress)"
  }
  assert {
    condition = (
      aws_vpc_security_group_ingress_rule.tasks_http_from_alb.security_group_id == aws_security_group.tasks.id &&
      aws_vpc_security_group_ingress_rule.tasks_http_from_alb.referenced_security_group_id == aws_security_group.alb.id &&
      aws_vpc_security_group_egress_rule.tasks_to_endpoints_https.security_group_id == aws_security_group.tasks.id &&
      aws_vpc_security_group_egress_rule.tasks_to_s3_gateway.security_group_id == aws_security_group.tasks.id &&
      aws_vpc_security_group_egress_rule.tasks_to_dynamodb_gateway.security_group_id == aws_security_group.tasks.id
    )
    error_message = "tasks security group rules must be the separate ingress from ALB and the three approved egress rules (no inline rules)"
  }
  assert {
    condition = (
      aws_vpc_security_group_ingress_rule.tasks_http_from_alb.security_group_id == aws_security_group.tasks.id &&
      aws_vpc_security_group_ingress_rule.tasks_http_from_alb.referenced_security_group_id == aws_security_group.alb.id &&
      aws_vpc_security_group_ingress_rule.tasks_http_from_alb.from_port == 8080 &&
      aws_vpc_security_group_ingress_rule.tasks_http_from_alb.to_port == 8080 &&
      aws_vpc_security_group_ingress_rule.tasks_http_from_alb.ip_protocol == "tcp" &&
      aws_vpc_security_group_ingress_rule.tasks_http_from_alb.cidr_ipv4 == null &&
      aws_vpc_security_group_ingress_rule.tasks_http_from_alb.cidr_ipv6 == null &&
      aws_vpc_security_group_ingress_rule.tasks_http_from_alb.prefix_list_id == null
    )
    error_message = "tasks security group must accept 8080 only from the ALB security group"
  }
  assert {
    condition = (
      aws_vpc_security_group_ingress_rule.endpoints_https_from_tasks.security_group_id == aws_security_group.endpoints.id &&
      aws_vpc_security_group_ingress_rule.endpoints_https_from_tasks.referenced_security_group_id == aws_security_group.tasks.id &&
      aws_vpc_security_group_ingress_rule.endpoints_https_from_tasks.from_port == 443 &&
      aws_vpc_security_group_ingress_rule.endpoints_https_from_tasks.to_port == 443 &&
      aws_vpc_security_group_ingress_rule.endpoints_https_from_tasks.ip_protocol == "tcp"
    )
    error_message = "endpoints security group must accept 443 only from the tasks security group"
  }
  assert {
    condition = (
      aws_vpc_security_group_egress_rule.tasks_to_endpoints_https.security_group_id == aws_security_group.tasks.id &&
      aws_vpc_security_group_egress_rule.tasks_to_endpoints_https.referenced_security_group_id == aws_security_group.endpoints.id &&
      aws_vpc_security_group_egress_rule.tasks_to_endpoints_https.from_port == 443 &&
      aws_vpc_security_group_egress_rule.tasks_to_endpoints_https.to_port == 443 &&
      aws_vpc_security_group_egress_rule.tasks_to_endpoints_https.ip_protocol == "tcp"
    )
    error_message = "tasks security group must reach the interface endpoints on 443 through the endpoints security group"
  }
  assert {
    condition = (
      aws_vpc_security_group_egress_rule.tasks_to_s3_gateway.security_group_id == aws_security_group.tasks.id &&
      aws_vpc_security_group_egress_rule.tasks_to_s3_gateway.prefix_list_id == aws_vpc_endpoint.s3.prefix_list_id &&
      aws_vpc_security_group_egress_rule.tasks_to_s3_gateway.from_port == 443 &&
      aws_vpc_security_group_egress_rule.tasks_to_s3_gateway.to_port == 443
    )
    error_message = "tasks security group must reach the S3 gateway endpoint prefix list on 443"
  }
  assert {
    condition = (
      aws_vpc_security_group_egress_rule.tasks_to_dynamodb_gateway.security_group_id == aws_security_group.tasks.id &&
      aws_vpc_security_group_egress_rule.tasks_to_dynamodb_gateway.prefix_list_id == aws_vpc_endpoint.dynamodb.prefix_list_id &&
      aws_vpc_security_group_egress_rule.tasks_to_dynamodb_gateway.from_port == 443 &&
      aws_vpc_security_group_egress_rule.tasks_to_dynamodb_gateway.to_port == 443
    )
    error_message = "tasks security group must reach the DynamoDB gateway endpoint prefix list on 443"
  }
  assert {
    condition = alltrue([
      for rule in [
        aws_vpc_security_group_ingress_rule.endpoints_https_from_tasks,
        aws_vpc_security_group_egress_rule.tasks_to_endpoints_https,
        aws_vpc_security_group_egress_rule.tasks_to_s3_gateway,
        aws_vpc_security_group_egress_rule.tasks_to_dynamodb_gateway,
      ] : rule.cidr_ipv4 == null && rule.cidr_ipv6 == null
    ])
    error_message = "no security group rule may declare a CIDR (no 0.0.0.0/0 and no DNS rule)"
  }
}

# ---- ALB, listener, target group and exact security group rules ------------------------------

run "alb_and_security_group_contracts" {
  command = apply

  assert {
    condition = (
      aws_lb.main.internal == true &&
      aws_lb.main.load_balancer_type == "application" &&
      aws_lb.main.enable_deletion_protection == true &&
      aws_lb.main.drop_invalid_header_fields == true &&
      aws_lb.main.xff_header_processing_mode == "preserve"
    )
    error_message = "ALB must be internal with deletion protection, dropped invalid headers and xff preserve"
  }
  assert {
    condition = (
      length(aws_lb.main.subnets) == length(aws_subnet.app) &&
      alltrue([for id in aws_lb.main.subnets : contains(aws_subnet.app[*].id, id)]) &&
      length(aws_lb.main.security_groups) == 1 &&
      contains(aws_lb.main.security_groups, aws_security_group.alb.id)
    )
    error_message = "ALB must be placed in the app subnets and use only the ALB security group"
  }
  assert {
    condition = (
      aws_lb_listener.https.port == 443 &&
      aws_lb_listener.https.protocol == "HTTPS" &&
      aws_lb_listener.https.ssl_policy == "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09" &&
      aws_lb_listener.https.certificate_arn == aws_acm_certificate_validation.origin.certificate_arn &&
      length(aws_lb_listener.https.default_action) == 1 &&
      aws_lb_listener.https.default_action[0].type == "forward" &&
      aws_lb_listener.https.default_action[0].target_group_arn == aws_lb_target_group.app.arn
    )
    error_message = "HTTPS 443 listener must use the TLS 1.2+ policy, origin certificate and app target group"
  }
  assert {
    condition = (
      aws_lb_target_group.app.port == 8080 &&
      aws_lb_target_group.app.protocol == "HTTP" &&
      aws_lb_target_group.app.target_type == "ip" &&
      aws_lb_target_group.app.vpc_id == aws_vpc.main.id &&
      length(aws_lb_target_group.app.health_check) == 1 &&
      aws_lb_target_group.app.health_check[0].enabled == true &&
      aws_lb_target_group.app.health_check[0].path == "/api/v1/health/ready" &&
      aws_lb_target_group.app.health_check[0].protocol == "HTTP" &&
      aws_lb_target_group.app.health_check[0].matcher == "200"
    )
    error_message = "app target group must be IP HTTP 8080 with ready endpoint health check matcher 200"
  }
  assert {
    condition = (
      aws_vpc_security_group_ingress_rule.alb_https_from_cloudfront.security_group_id == aws_security_group.alb.id &&
      aws_vpc_security_group_ingress_rule.alb_https_from_cloudfront.prefix_list_id == "pl-0a1b2c3d4e5f67890" &&
      aws_vpc_security_group_ingress_rule.alb_https_from_cloudfront.from_port == 443 &&
      aws_vpc_security_group_ingress_rule.alb_https_from_cloudfront.to_port == 443 &&
      aws_vpc_security_group_ingress_rule.alb_https_from_cloudfront.ip_protocol == "tcp" &&
      aws_vpc_security_group_ingress_rule.alb_https_from_cloudfront.cidr_ipv4 == null &&
      aws_vpc_security_group_ingress_rule.alb_https_from_cloudfront.cidr_ipv6 == null &&
      aws_vpc_security_group_ingress_rule.alb_https_from_cloudfront.referenced_security_group_id == null
    )
    error_message = "ALB security group ingress must be only TCP/443 from the CloudFront prefix list through the separate rule"
  }
  assert {
    condition = (
      aws_vpc_security_group_egress_rule.alb_to_tasks_http.security_group_id == aws_security_group.alb.id &&
      aws_vpc_security_group_egress_rule.alb_to_tasks_http.referenced_security_group_id == aws_security_group.tasks.id &&
      aws_vpc_security_group_egress_rule.alb_to_tasks_http.from_port == 8080 &&
      aws_vpc_security_group_egress_rule.alb_to_tasks_http.to_port == 8080 &&
      aws_vpc_security_group_egress_rule.alb_to_tasks_http.ip_protocol == "tcp" &&
      aws_vpc_security_group_egress_rule.alb_to_tasks_http.cidr_ipv4 == null &&
      aws_vpc_security_group_egress_rule.alb_to_tasks_http.cidr_ipv6 == null &&
      aws_vpc_security_group_egress_rule.alb_to_tasks_http.prefix_list_id == null
    )
    error_message = "ALB security group egress must be only TCP/8080 to the tasks security group"
  }
  assert {
    condition = (
      aws_vpc_security_group_ingress_rule.tasks_http_from_alb.security_group_id == aws_security_group.tasks.id &&
      aws_vpc_security_group_ingress_rule.tasks_http_from_alb.referenced_security_group_id == aws_security_group.alb.id &&
      aws_vpc_security_group_ingress_rule.tasks_http_from_alb.from_port == 8080 &&
      aws_vpc_security_group_ingress_rule.tasks_http_from_alb.to_port == 8080 &&
      aws_vpc_security_group_ingress_rule.tasks_http_from_alb.ip_protocol == "tcp" &&
      aws_vpc_security_group_ingress_rule.tasks_http_from_alb.cidr_ipv4 == null &&
      aws_vpc_security_group_ingress_rule.tasks_http_from_alb.cidr_ipv6 == null &&
      aws_vpc_security_group_ingress_rule.tasks_http_from_alb.prefix_list_id == null &&
      aws_vpc_security_group_egress_rule.tasks_to_endpoints_https.from_port == 443 &&
      aws_vpc_security_group_egress_rule.tasks_to_endpoints_https.referenced_security_group_id == aws_security_group.endpoints.id &&
      aws_vpc_security_group_egress_rule.tasks_to_s3_gateway.prefix_list_id == aws_vpc_endpoint.s3.prefix_list_id &&
      aws_vpc_security_group_egress_rule.tasks_to_dynamodb_gateway.prefix_list_id == aws_vpc_endpoint.dynamodb.prefix_list_id
    )
    error_message = "tasks security group must accept 8080 only from ALB through its separate rule and keep only the three approved egress rules"
  }
}

# ---- ECS IAM roles and policies --------------------------------------------------------------

run "ecs_iam_roles_and_trust" {
  command = apply

  assert {
    condition = alltrue([
      for role in [aws_iam_role.ecs_execution, aws_iam_role.ecs_task] : alltrue([
        for st in jsondecode(role.assume_role_policy).Statement :
        st.Effect == "Allow" &&
        st.Principal.Service == "ecs-tasks.amazonaws.com" &&
        st.Action == "sts:AssumeRole" &&
        st.Condition.StringEquals["aws:SourceAccount"] == "111122223333" &&
        st.Condition.ArnLike["aws:SourceArn"] == "arn:aws:ecs:us-east-1:111122223333:*"
      ])
    ])
    error_message = "both ECS roles must trust ecs-tasks.amazonaws.com with exact SourceAccount and the documented SourceArn wildcard"
  }
  assert {
    condition     = aws_iam_role.ecs_execution.name == "fleetsec-staging-ecs-execution" && aws_iam_role.ecs_task.name == "fleetsec-staging-ecs-task"
    error_message = "execution and task roles must be separate roles"
  }
}

run "ecs_execution_role_policies" {
  command = apply

  assert {
    condition = one([
      for st in jsondecode(aws_iam_role_policy.ecs_execution_base.policy).Statement :
      st.Resource if st.Sid == "AllowEcrAuthorizationToken"
    ]) == "*"
    error_message = "ecr:GetAuthorizationToken must keep the declared Resource \"*\" exception"
  }
  assert {
    condition = one([
      for st in jsondecode(aws_iam_role_policy.ecs_execution_base.policy).Statement :
      st.Action if st.Sid == "AllowEcrAuthorizationToken"
    ])[0] == "ecr:GetAuthorizationToken"
    error_message = "AllowEcrAuthorizationToken must only allow ecr:GetAuthorizationToken"
  }
  assert {
    condition = toset(one([
      for st in jsondecode(aws_iam_role_policy.ecs_execution_base.policy).Statement :
      st.Resource if st.Sid == "AllowEcrRepositoryPull"
    ])) == toset(["arn:aws:ecr:us-east-1:111122223333:repository/fleetsec-staging-api"])
    error_message = "ECR pull permissions must be scoped to the repository ARN"
  }
  assert {
    condition = toset(one([
      for st in jsondecode(aws_iam_role_policy.ecs_execution_base.policy).Statement :
      st.Resource if st.Sid == "AllowEcsTaskLogWrites"
      ])) == toset([
      "arn:aws:logs:us-east-1:111122223333:log-group:/fleetsec-staging/ecs/app",
      "arn:aws:logs:us-east-1:111122223333:log-group:/fleetsec-staging/ecs/app:*",
    ])
    error_message = "logs permissions must be scoped to the ECS task log group"
  }
  assert {
    condition = toset(one([
      for st in jsondecode(aws_iam_role_policy.ecs_execution_secrets.policy).Statement :
      st.Resource if st.Sid == "AllowReadAppSecrets"
      ])) == toset([
      aws_secretsmanager_secret.jwt_signing_key.arn,
      aws_secretsmanager_secret.auth_account_hmac_key.arn,
      aws_secretsmanager_secret.fleetpay_api_key.arn,
    ])
    error_message = "GetSecretValue must be scoped only to the three application secrets (JWT, HMAC, FleetPay)"
  }
  assert {
    condition = one([
      for st in jsondecode(aws_iam_role_policy.ecs_execution_secrets.policy).Statement :
      st.Resource if st.Sid == "AllowDecryptAppSecretsCmk"
    ])[0] == aws_kms_key.secrets.arn
    error_message = "kms:Decrypt must be scoped to the secrets CMK"
  }
  assert {
    condition = alltrue([
      for st in jsondecode(aws_iam_role_policy.ecs_execution_secrets.policy).Statement :
      st.Sid != "AllowDecryptAppSecretsCmk" ? true : (
        toset(st.Condition.StringEquals["kms:EncryptionContext:SecretARN"]) == toset([
          aws_secretsmanager_secret.jwt_signing_key.arn,
          aws_secretsmanager_secret.auth_account_hmac_key.arn,
          aws_secretsmanager_secret.fleetpay_api_key.arn,
        ]) &&
        st.Condition.StringEquals["kms:ViaService"] == "secretsmanager.us-east-1.amazonaws.com"
      )
    ])
    error_message = "kms:Decrypt must be restricted to Secrets Manager and the three app secrets"
  }
  assert {
    condition = one([
      for st in jsondecode(aws_iam_role_policy.ecs_execution_secrets.policy).Statement :
      st.Action if st.Sid == "AllowReadRdsMasterSecret"
    ]) == ["secretsmanager:GetSecretValue"]
    error_message = "RDS master secret statement must allow only secretsmanager:GetSecretValue"
  }
  assert {
    condition = one([
      for st in jsondecode(aws_iam_role_policy.ecs_execution_secrets.policy).Statement :
      st.Resource if st.Sid == "AllowReadRdsMasterSecret"
    ]) == [aws_db_instance.main.master_user_secret[0].secret_arn]
    error_message = "RDS master secret GetSecretValue must be scoped to the exact RDS-managed secret ARN"
  }
  assert {
    condition = one([
      for st in jsondecode(aws_iam_role_policy.ecs_execution_secrets.policy).Statement :
      st.Resource if st.Sid == "AllowDecryptRdsMasterSecretCmk"
    ]) == [aws_kms_key.rds.arn]
    error_message = "RDS master secret kms:Decrypt must be scoped to the RDS CMK"
  }
  assert {
    condition = alltrue([
      for st in jsondecode(aws_iam_role_policy.ecs_execution_secrets.policy).Statement :
      st.Sid != "AllowDecryptRdsMasterSecretCmk" ? true : (
        toset(st.Action) == toset(["kms:Decrypt"]) &&
        toset(keys(st.Condition.StringEquals)) == toset(["kms:ViaService", "kms:EncryptionContext:SecretARN"]) &&
        st.Condition.StringEquals["kms:ViaService"] == "secretsmanager.us-east-1.amazonaws.com" &&
        st.Condition.StringEquals["kms:EncryptionContext:SecretARN"] == aws_db_instance.main.master_user_secret[0].secret_arn
      )
    ])
    error_message = "RDS master secret kms:Decrypt must use exact ViaService and SecretARN encryption context equal to the RDS secret ARN"
  }
  assert {
    condition = (
      jsondecode(aws_iam_role_policy.ecs_task.policy).Statement == null ||
      !strcontains(aws_iam_role_policy.ecs_task.policy, aws_db_instance.main.master_user_secret[0].secret_arn)
    )
    error_message = "task role must remain unchanged and must not reference the RDS master secret"
  }
}

run "ecs_task_role_policy_dynamodb_only" {
  command = apply

  assert {
    condition     = length(jsondecode(aws_iam_role_policy.ecs_task.policy).Statement) == 1
    error_message = "task role policy must contain a single statement"
  }
  assert {
    condition = toset(one([
      for st in jsondecode(aws_iam_role_policy.ecs_task.policy).Statement :
      st.Action if st.Sid == "AllowRateLimitTableDataOperations"
    ])) == toset(["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:DeleteItem"])
    error_message = "task role must allow only the DynamoDB actions the code uses"
  }
  assert {
    condition = one([
      for st in jsondecode(aws_iam_role_policy.ecs_task.policy).Statement :
      st.Resource if st.Sid == "AllowRateLimitTableDataOperations"
    ])[0] == "arn:aws:dynamodb:us-east-1:111122223333:table/fleetsec-staging-rate-limits"
    error_message = "task role DynamoDB actions must be scoped to the rate limit table ARN"
  }
  assert {
    condition = one([
      for st in jsondecode(aws_kms_key.dynamodb.policy).Statement :
      st.Principal.AWS if st.Sid == "AllowTaskRoleTableUse"
    ]) == "arn:aws:iam::111122223333:role/fleetsec-staging-ecs-task"
    error_message = "DynamoDB CMK key policy must grant table use to the task role only"
  }
  assert {
    condition = one([
      for st in jsondecode(aws_kms_key.dynamodb.policy).Statement :
      st.Condition.StringEquals["kms:EncryptionContext:aws:dynamodb:tableName"] if st.Sid == "AllowTaskRoleTableUse"
    ]) == "fleetsec-staging-rate-limits"
    error_message = "DynamoDB CMK key policy must restrict decryption to the rate limit table"
  }
}

# ---- ECS cluster, task definition and log groups ---------------------------------------------

run "ecs_log_groups_encrypted" {
  command = apply

  assert {
    condition = alltrue([
      for lg in [aws_cloudwatch_log_group.ecs_app, aws_cloudwatch_log_group.ecs_exec] :
      lg.kms_key_id == aws_kms_key.logs.arn && lg.retention_in_days == 365
    ])
    error_message = "ECS log groups must be encrypted with the logs CMK and retained 365 days"
  }
  assert {
    condition     = aws_cloudwatch_log_group.ecs_app.name == "/fleetsec-staging/ecs/app"
    error_message = "ECS task log group name mismatch"
  }
  assert {
    condition     = aws_cloudwatch_log_group.ecs_exec.name == "/fleetsec-staging/ecs/exec"
    error_message = "ECS Exec log group name mismatch"
  }
}

run "ecs_cluster_configuration" {
  command = apply

  assert {
    condition     = aws_ecs_cluster.main.name == "fleetsec-staging-cluster"
    error_message = "ECS cluster name mismatch"
  }
  assert {
    condition     = anytrue([for s in aws_ecs_cluster.main.setting : s.name == "containerInsights" && s.value == "enabled"])
    error_message = "ECS cluster must enable Container Insights"
  }
  assert {
    condition     = aws_ecs_cluster.main.configuration[0].managed_storage_configuration[0].fargate_ephemeral_storage_kms_key_id == aws_kms_key.ecs.arn
    error_message = "ECS cluster must encrypt Fargate ephemeral storage with the ECS CMK"
  }
  assert {
    condition = (
      aws_ecs_cluster.main.configuration[0].execute_command_configuration[0].logging == "OVERRIDE" &&
      aws_ecs_cluster.main.configuration[0].execute_command_configuration[0].kms_key_id == aws_kms_key.ecs.arn &&
      aws_ecs_cluster.main.configuration[0].execute_command_configuration[0].log_configuration[0].cloud_watch_encryption_enabled == true &&
      aws_ecs_cluster.main.configuration[0].execute_command_configuration[0].log_configuration[0].cloud_watch_log_group_name == aws_cloudwatch_log_group.ecs_exec.name
    )
    error_message = "The ECS Exec cluster configuration required by CKV_AWS_223/224 must specify OVERRIDE logging encrypted with the ECS CMK"
  }
}

run "ecs_key_policy_fargate_conditions" {
  command = apply

  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.ecs.policy).Statement :
      s.Principal.Service if s.Sid == "AllowFargateGenerateDataKey"
    ]) == "fargate.amazonaws.com"
    error_message = "ECS CMK key policy must allow fargate.amazonaws.com for GenerateDataKeyWithoutPlaintext"
  }
  assert {
    condition = alltrue([
      for s in jsondecode(aws_kms_key.ecs.policy).Statement : s.Sid == "AllowFargateGenerateDataKey" ? (
        s.Action[0] == "kms:GenerateDataKeyWithoutPlaintext" &&
        s.Condition.StringEquals["kms:EncryptionContext:aws:ecs:clusterAccount"] == "111122223333" &&
        s.Condition.StringEquals["kms:EncryptionContext:aws:ecs:clusterName"] == "fleetsec-staging-cluster"
      ) : true
    ])
    error_message = "Fargate GenerateDataKeyWithoutPlaintext must be restricted to the cluster encryption context"
  }
  assert {
    condition = alltrue([
      for s in jsondecode(aws_kms_key.ecs.policy).Statement : s.Sid == "AllowFargateCreateGrant" ? (
        s.Action[0] == "kms:CreateGrant" &&
        s.Condition.StringEquals["kms:EncryptionContext:aws:ecs:clusterAccount"] == "111122223333" &&
        s.Condition.StringEquals["kms:EncryptionContext:aws:ecs:clusterName"] == "fleetsec-staging-cluster" &&
        s.Condition["ForAllValues:StringEquals"]["kms:GrantOperations"] == ["Decrypt"]
      ) : true
    ])
    error_message = "Fargate CreateGrant must be restricted to the cluster encryption context and Decrypt"
  }
}

run "logs_key_policy_ecs_log_group_contexts" {
  command = apply

  assert {
    condition = alltrue([
      for pair in [
        { sid = "AllowCloudWatchLogsEcsApp", arn = "arn:aws:logs:us-east-1:111122223333:log-group:/fleetsec-staging/ecs/app" },
        { sid = "AllowCloudWatchLogsEcsExec", arn = "arn:aws:logs:us-east-1:111122223333:log-group:/fleetsec-staging/ecs/exec" },
        { sid = "AllowEcsExecutionRoleLogs", arn = "arn:aws:logs:us-east-1:111122223333:log-group:/fleetsec-staging/ecs/app" },
        ] : length([
          for s in jsondecode(aws_kms_key.logs.policy).Statement :
          s.Sid if s.Sid == pair.sid && s.Condition.ArnEquals["kms:EncryptionContext:aws:logs:arn"] == pair.arn
      ]) == 1
    ])
    error_message = "logs CMK must have one declaration per ECS log group with the exact encryption context"
  }
  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.logs.policy).Statement :
      s.Principal.AWS if s.Sid == "AllowEcsExecutionRoleLogs"
    ]) == "arn:aws:iam::111122223333:role/fleetsec-staging-ecs-execution"
    error_message = "logs CMK must allow the ECS execution role for its log group"
  }
}

run "ecs_task_definition_controls" {
  command = apply

  assert {
    condition = (
      aws_ecs_task_definition.app.family == "fleetsec-staging-api" &&
      contains(aws_ecs_task_definition.app.requires_compatibilities, "FARGATE") &&
      aws_ecs_task_definition.app.network_mode == "awsvpc" &&
      aws_ecs_task_definition.app.cpu == "512" &&
      aws_ecs_task_definition.app.memory == "1024"
    )
    error_message = "ECS task definition must be Fargate awsvpc with cpu 512 and memory 1024"
  }
  assert {
    condition = (
      aws_ecs_task_definition.app.runtime_platform[0].operating_system_family == "LINUX" &&
      aws_ecs_task_definition.app.runtime_platform[0].cpu_architecture == "X86_64"
    )
    error_message = "ECS task definition must use LINUX X86_64 matching the image built by the repo"
  }
  assert {
    condition     = aws_ecs_task_definition.app.execution_role_arn != aws_ecs_task_definition.app.task_role_arn
    error_message = "execution and task roles must be different"
  }
  assert {
    condition     = toset([for v in aws_ecs_task_definition.app.volume : v.name]) == toset(["app-data", "tmp"])
    error_message = "task definition must declare the app-data and tmp ephemeral volumes"
  }
  assert {
    condition = toset([for v in aws_ecs_task_definition.app.volume : v.name]) == toset(["app-data", "tmp"]) && alltrue([
      for v in aws_ecs_task_definition.app.volume : v.host_path == null && length(v.docker_volume_configuration) == 0 && length(v.efs_volume_configuration) == 0
    ])
    error_message = "task volumes must be ephemeral Fargate volumes"
  }
}

run "ecs_container_definition_controls" {
  command = apply

  assert {
    condition     = length(jsondecode(aws_ecs_task_definition.app.container_definitions)) == 1
    error_message = "task definition must define exactly one container"
  }
  assert {
    condition = alltrue([
      for c in jsondecode(aws_ecs_task_definition.app.container_definitions) :
      c.name == "app" &&
      c.image == "111122223333.dkr.ecr.us-east-1.amazonaws.com/fleetsec-staging-api:1.0.0" &&
      c.essential == true &&
      c.readonlyRootFilesystem == true &&
      try(c.privileged, false) == false
    ])
    error_message = "container must be non-privileged with a read-only root filesystem and the immutable ECR image"
  }
  assert {
    condition = alltrue([
      for c in jsondecode(aws_ecs_task_definition.app.container_definitions) : anytrue([
        for pm in c.portMappings : pm.containerPort == 8080
      ])
    ])
    error_message = "container must expose port 8080"
  }
  assert {
    condition = alltrue([
      for c in jsondecode(aws_ecs_task_definition.app.container_definitions) : (
        toset([for e in c.environment : e.name]) == toset(["RATE_LIMIT_STORE", "DYNAMODB_TABLE", "AWS_REGION", "FLEETSEC_DB", "TRUSTED_PROXY_NETWORKS", "FORWARDED_HEADERS_LIMIT"]) &&
        anytrue([for e in c.environment : e.name == "RATE_LIMIT_STORE" && e.value == "dynamodb"]) &&
        anytrue([for e in c.environment : e.name == "DYNAMODB_TABLE" && e.value == "fleetsec-staging-rate-limits"]) &&
        anytrue([for e in c.environment : e.name == "AWS_REGION" && e.value == "us-east-1"]) &&
        anytrue([for e in c.environment : e.name == "FLEETSEC_DB" && e.value == "/app/data/fleetsec.db"]) &&
        anytrue([for e in c.environment : e.name == "TRUSTED_PROXY_NETWORKS" && e.value == join(",", aws_subnet.app[*].cidr_block)]) &&
        anytrue([for e in c.environment : e.name == "FORWARDED_HEADERS_LIMIT" && e.value == "1"])
      )
    ])
    error_message = "container environment must enable the DynamoDB rate limiter, trust only the app subnet CIDRs and bound forwarded headers to 1"
  }
  assert {
    condition = alltrue([
      for c in jsondecode(aws_ecs_task_definition.app.container_definitions) : alltrue([
        for e in c.environment : !contains(["DYNAMODB_SERVICE_URL", "SECRETS_BROKER_CA_URL", "FLEETPAY_API_KEY_URL", "JWT_SIGNING_KEY_URL", "AUTH_ACCOUNT_HMAC_KEY_URL", "FLEETPAY_URL", "DIAG_ALLOWED_HOSTS", "CORS_ALLOWED_ORIGINS", "AUTH_IP_LIMIT"], e.name)
      ])
    ])
    error_message = "task definition must not contain local lab variables"
  }
  assert {
    condition = alltrue([
      for c in jsondecode(aws_ecs_task_definition.app.container_definitions) :
      toset([for s in c.secrets : s.name]) == toset(["JWT_SIGNING_KEY", "AUTH_ACCOUNT_HMAC_KEY", "FLEETPAY_API_KEY", "FLEETSEC_DB_CREDENTIALS"]) &&
      anytrue([for s in c.secrets : s.name == "JWT_SIGNING_KEY" && s.valueFrom == aws_secretsmanager_secret.jwt_signing_key.arn]) &&
      anytrue([for s in c.secrets : s.name == "AUTH_ACCOUNT_HMAC_KEY" && s.valueFrom == aws_secretsmanager_secret.auth_account_hmac_key.arn]) &&
      anytrue([for s in c.secrets : s.name == "FLEETPAY_API_KEY" && s.valueFrom == aws_secretsmanager_secret.fleetpay_api_key.arn]) &&
      anytrue([for s in c.secrets : s.name == "FLEETSEC_DB_CREDENTIALS" && s.valueFrom == aws_db_instance.main.master_user_secret[0].secret_arn])
    ])
    error_message = "container secrets must use valueFrom with the two app secrets, the FleetPay secret ARN and the exact RDS-managed master secret ARN"
  }
  assert {
    condition = alltrue([
      for c in jsondecode(aws_ecs_task_definition.app.container_definitions) : toset([
        for m in c.mountPoints : "${m.sourceVolume}:${m.containerPath}"
      ]) == toset(["app-data:/app/data", "tmp:/tmp"])
    ])
    error_message = "container must mount /app/data and /tmp as writable ephemeral volumes"
  }
  assert {
    condition = alltrue([
      for c in jsondecode(aws_ecs_task_definition.app.container_definitions) :
      c.logConfiguration.logDriver == "awslogs" &&
      c.logConfiguration.options["awslogs-group"] == "/fleetsec-staging/ecs/app" &&
      c.logConfiguration.options["awslogs-region"] == "us-east-1"
    ])
    error_message = "container must log to the encrypted ECS task log group through awslogs"
  }
}

run "ecs_service_controls" {
  command = apply

  assert {
    condition = (
      aws_ecs_service.app.name == "fleetsec-staging-api" &&
      aws_ecs_service.app.desired_count == 1 &&
      aws_ecs_service.app.launch_type == "FARGATE" &&
      aws_ecs_service.app.platform_version == "LATEST" &&
      aws_ecs_service.app.enable_execute_command == false &&
      aws_ecs_service.app.deployment_maximum_percent == 100 &&
      aws_ecs_service.app.deployment_minimum_healthy_percent == 0 &&
      aws_ecs_service.app.health_check_grace_period_seconds == 60 &&
      aws_ecs_service.app.cluster == aws_ecs_cluster.main.id &&
      aws_ecs_service.app.task_definition == aws_ecs_task_definition.app.arn
    )
    error_message = "ECS service must be FARGATE LATEST, desired 1, ECS Exec disabled, deployment 100/0 and grace period 60"
  }
  assert {
    condition = (
      length(aws_ecs_service.app.network_configuration) == 1 &&
      length(aws_ecs_service.app.network_configuration[0].subnets) == length(aws_subnet.app) &&
      alltrue([for id in aws_ecs_service.app.network_configuration[0].subnets : contains(aws_subnet.app[*].id, id)]) &&
      length(aws_ecs_service.app.network_configuration[0].security_groups) == 1 &&
      contains(aws_ecs_service.app.network_configuration[0].security_groups, aws_security_group.tasks.id) &&
      aws_ecs_service.app.network_configuration[0].assign_public_ip == false
    )
    error_message = "ECS service must run in app subnets without public IP using the tasks security group"
  }
  assert {
    condition = (
      length(aws_ecs_service.app.load_balancer) == 1 &&
      length([
        for lb in aws_ecs_service.app.load_balancer :
        lb if lb.target_group_arn == aws_lb_target_group.app.arn && lb.container_name == "app" && lb.container_port == 8080
      ]) == 1
    )
    error_message = "ECS service must be registered in the app target group on container port 8080"
  }
}

run "acm_certificates_dns_validation" {
  command = apply

  assert {
    condition = (
      aws_acm_certificate.viewer.domain_name == "app.fleetsec.example.test" &&
      aws_acm_certificate.viewer.validation_method == "DNS" &&
      aws_acm_certificate.origin.domain_name == "origin.fleetsec.example.test" &&
      aws_acm_certificate.origin.validation_method == "DNS"
    )
    error_message = "both viewer and origin certificates must be public ACM certificates with DNS validation"
  }
  assert {
    condition = (
      !strcontains(aws_acm_certificate.viewer.domain_name, "*") &&
      !strcontains(aws_acm_certificate.origin.domain_name, "*")
    )
    error_message = "certificate domain names must not contain wildcards"
  }
  assert {
    condition = (
      aws_route53_record.viewer_validation.zone_id == "Z0123456789ABCDEFGHIJ" &&
      aws_route53_record.viewer_validation.type == "CNAME" &&
      aws_route53_record.viewer_validation.name == tolist(aws_acm_certificate.viewer.domain_validation_options)[0].resource_record_name &&
      contains(aws_route53_record.viewer_validation.records, tolist(aws_acm_certificate.viewer.domain_validation_options)[0].resource_record_value) &&
      aws_route53_record.origin_validation.zone_id == "Z0123456789ABCDEFGHIJ" &&
      aws_route53_record.origin_validation.type == "CNAME" &&
      aws_route53_record.origin_validation.name == tolist(aws_acm_certificate.origin.domain_validation_options)[0].resource_record_name &&
      contains(aws_route53_record.origin_validation.records, tolist(aws_acm_certificate.origin.domain_validation_options)[0].resource_record_value)
    )
    error_message = "both DNS validation CNAME records must target the supplied hosted zone with the ACM validation values"
  }
  assert {
    condition = (
      aws_acm_certificate_validation.viewer.certificate_arn == aws_acm_certificate.viewer.arn &&
      contains(aws_acm_certificate_validation.viewer.validation_record_fqdns, aws_route53_record.viewer_validation.fqdn) &&
      aws_acm_certificate_validation.origin.certificate_arn == aws_acm_certificate.origin.arn &&
      contains(aws_acm_certificate_validation.origin.validation_record_fqdns, aws_route53_record.origin_validation.fqdn)
    )
    error_message = "each certificate validation must reference its certificate ARN and its validation CNAME record"
  }
}

run "rejects_invalid_hosted_zone_id" {
  command = plan

  variables {
    hosted_zone_id = "not-a-zone-id"
  }

  expect_failures = [var.hosted_zone_id]
}

run "rejects_wildcard_viewer_domain" {
  command = plan

  variables {
    viewer_domain_name = "*.example.test"
  }

  expect_failures = [var.viewer_domain_name]
}

run "rejects_wildcard_origin_domain" {
  command = plan

  variables {
    origin_domain_name = "*.example.test"
  }

  expect_failures = [var.origin_domain_name]
}

run "rejects_invalid_cloudfront_prefix_list_id" {
  command = plan

  variables {
    cloudfront_prefix_list_id = "not-a-prefix-list"
  }

  expect_failures = [var.cloudfront_prefix_list_id]
}

run "rejects_latest_image_tag" {
  command = plan

  variables {
    image_tag = "latest"
  }

  expect_failures = [var.image_tag]
}

run "rejects_invalid_image_tag" {
  command = plan

  variables {
    image_tag = "not a tag"
  }

  expect_failures = [var.image_tag]
}

# ---- WAF (block 4b-2b) ------------------------------------------------------------------------

run "waf_cloudfront_web_acl_contract" {
  command = apply

  assert {
    condition = (
      aws_wafv2_web_acl.cloudfront.name == "fleetsec-staging-cloudfront" &&
      aws_wafv2_web_acl.cloudfront.scope == "CLOUDFRONT" &&
      length(aws_wafv2_web_acl.cloudfront.default_action) == 1 &&
      length(aws_wafv2_web_acl.cloudfront.default_action[0].allow) == 1 &&
      aws_wafv2_web_acl.cloudfront.visibility_config[0].cloudwatch_metrics_enabled == true &&
      aws_wafv2_web_acl.cloudfront.visibility_config[0].sampled_requests_enabled == true
    )
    error_message = "CloudFront web ACL must have default allow and metrics/sampled requests enabled"
  }
  assert {
    condition = (
      length(aws_wafv2_web_acl.cloudfront.rule) == 5 &&
      { for r in aws_wafv2_web_acl.cloudfront.rule : r.name => r.priority } == {
        "geo-block"                = 1
        "login-rate-limit"         = 2
        "managed-sqli"             = 3
        "managed-known-bad-inputs" = 4
        "managed-common-rule-set"  = 5
      } &&
      alltrue([for r in aws_wafv2_web_acl.cloudfront.rule : r.visibility_config[0].cloudwatch_metrics_enabled && r.visibility_config[0].sampled_requests_enabled])
    )
    error_message = "CloudFront web ACL must declare its five rules inline with explicit priorities 1..5 and per-rule metrics/sampled requests"
  }
  assert {
    condition = (
      length(one([for r in aws_wafv2_web_acl.cloudfront.rule : r if r.name == "geo-block"]).action[0].block) == 1 &&
      jsonencode([for r in aws_wafv2_web_acl.cloudfront.rule : sort(r.statement[0].and_statement[0].statement[0].not_statement[0].statement[0].geo_match_statement[0].country_codes) if r.name == "geo-block"]) == jsonencode([["CO", "PE", "US"]]) &&
      [for r in aws_wafv2_web_acl.cloudfront.rule : r.statement[0].and_statement[0].statement[1].not_statement[0].statement[0].ip_set_reference_statement[0].arn if r.name == "geo-block"] == [aws_wafv2_ip_set.geo_exceptions.arn]
    )
    error_message = "geo rule must block outside CO/PE/US unless the IP is in the exceptions IP set"
  }
  assert {
    condition = (
      [for r in aws_wafv2_web_acl.cloudfront.rule : r.statement[0].rate_based_statement[0].limit if r.name == "login-rate-limit"] == [1000] &&
      [for r in aws_wafv2_web_acl.cloudfront.rule : r.statement[0].rate_based_statement[0].evaluation_window_sec if r.name == "login-rate-limit"] == [300] &&
      [for r in aws_wafv2_web_acl.cloudfront.rule : r.statement[0].rate_based_statement[0].aggregate_key_type if r.name == "login-rate-limit"] == ["IP"] &&
      [for r in aws_wafv2_web_acl.cloudfront.rule : r.statement[0].rate_based_statement[0].scope_down_statement[0].and_statement[0].statement[0].byte_match_statement[0].search_string if r.name == "login-rate-limit"] == ["POST"] &&
      [for r in aws_wafv2_web_acl.cloudfront.rule : r.statement[0].rate_based_statement[0].scope_down_statement[0].and_statement[0].statement[0].byte_match_statement[0].positional_constraint if r.name == "login-rate-limit"] == ["EXACTLY"] &&
      length([for r in aws_wafv2_web_acl.cloudfront.rule : r if r.name == "login-rate-limit" && length(r.statement[0].rate_based_statement[0].scope_down_statement[0].and_statement[0].statement[0].byte_match_statement[0].field_to_match[0].method) == 1]) == 1 &&
      [for r in aws_wafv2_web_acl.cloudfront.rule : r.statement[0].rate_based_statement[0].scope_down_statement[0].and_statement[0].statement[1].byte_match_statement[0].search_string if r.name == "login-rate-limit"] == ["/api/v1/auth/login"] &&
      [for r in aws_wafv2_web_acl.cloudfront.rule : r.statement[0].rate_based_statement[0].scope_down_statement[0].and_statement[0].statement[1].byte_match_statement[0].positional_constraint if r.name == "login-rate-limit"] == ["EXACTLY"] &&
      length([for r in aws_wafv2_web_acl.cloudfront.rule : r if r.name == "login-rate-limit" && length(r.statement[0].rate_based_statement[0].scope_down_statement[0].and_statement[0].statement[1].byte_match_statement[0].field_to_match[0].uri_path) == 1]) == 1 &&
      length(one([for r in aws_wafv2_web_acl.cloudfront.rule : r if r.name == "login-rate-limit"]).action[0].block) == 1
    )
    error_message = "login rate limit must be 1000 per 300 s aggregated by IP, scope-down to POST on the exact /api/v1/auth/login URI, action block"
  }
  assert {
    condition = (
      one([for r in aws_wafv2_web_acl.cloudfront.rule : r if r.name == "managed-sqli"]).statement[0].managed_rule_group_statement[0].name == "AWSManagedRulesSQLiRuleSet" &&
      one([for r in aws_wafv2_web_acl.cloudfront.rule : r if r.name == "managed-sqli"]).statement[0].managed_rule_group_statement[0].vendor_name == "AWS" &&
      one([for r in aws_wafv2_web_acl.cloudfront.rule : r if r.name == "managed-sqli"]).statement[0].managed_rule_group_statement[0].version == "Version_2.7" &&
      length(one([for r in aws_wafv2_web_acl.cloudfront.rule : r if r.name == "managed-sqli"]).override_action[0].none) == 1 &&
      jsonencode(sort([for o in one([for r in aws_wafv2_web_acl.cloudfront.rule : r if r.name == "managed-sqli"]).statement[0].managed_rule_group_statement[0].rule_action_override : o.name])) == jsonencode([
        "SQLiMultibyteEscapeBypass_BODY",
        "SQLiMultibyteEscapeBypass_HEADER",
        "SQLiMultibyteEscapeBypass_QUERYARGUMENTS",
        "SQLiMultibyteEscapeBypass_URIPATH",
      ]) &&
      alltrue([for o in one([for r in aws_wafv2_web_acl.cloudfront.rule : r if r.name == "managed-sqli"]).statement[0].managed_rule_group_statement[0].rule_action_override : length(o.action_to_use) == 1 && length(o.action_to_use[0].block) == 1])
    )
    error_message = "SQLi rule must pin Version_2.7 and override the four Count rules to BLOCK by name"
  }
  assert {
    condition = (
      one([for r in aws_wafv2_web_acl.cloudfront.rule : r if r.name == "managed-known-bad-inputs"]).statement[0].managed_rule_group_statement[0].name == "AWSManagedRulesKnownBadInputsRuleSet" &&
      one([for r in aws_wafv2_web_acl.cloudfront.rule : r if r.name == "managed-known-bad-inputs"]).statement[0].managed_rule_group_statement[0].version == "Version_1.30" &&
      length(one([for r in aws_wafv2_web_acl.cloudfront.rule : r if r.name == "managed-known-bad-inputs"]).override_action[0].none) == 1 &&
      jsonencode(sort([for o in one([for r in aws_wafv2_web_acl.cloudfront.rule : r if r.name == "managed-known-bad-inputs"]).statement[0].managed_rule_group_statement[0].rule_action_override : o.name])) == jsonencode([
        "ApacheMod_HTTP2",
        "Java4Shell_AUTHORIZATION_HEADER",
        "Java4Shell_BODY",
        "Java4Shell_HEADER",
        "Java4Shell_QUERYARGUMENTS",
        "Ruby2Shell_METHODOVERRIDE_HEADER",
        "Ruby2Shell_MULTIPARTMETHOD",
        "Ruby2Shell_MethodOverride_BODY",
      ]) &&
      alltrue([for o in one([for r in aws_wafv2_web_acl.cloudfront.rule : r if r.name == "managed-known-bad-inputs"]).statement[0].managed_rule_group_statement[0].rule_action_override : length(o.action_to_use) == 1 && length(o.action_to_use[0].block) == 1])
    )
    error_message = "KnownBadInputs rule must pin Version_1.30 and override the eight Count rules to BLOCK by name without a global override"
  }
  assert {
    condition = (
      one([for r in aws_wafv2_web_acl.cloudfront.rule : r if r.name == "managed-common-rule-set"]).statement[0].managed_rule_group_statement[0].name == "AWSManagedRulesCommonRuleSet" &&
      one([for r in aws_wafv2_web_acl.cloudfront.rule : r if r.name == "managed-common-rule-set"]).statement[0].managed_rule_group_statement[0].version == "Version_1.24" &&
      length(one([for r in aws_wafv2_web_acl.cloudfront.rule : r if r.name == "managed-common-rule-set"]).override_action[0].none) == 1 &&
      length(one([for r in aws_wafv2_web_acl.cloudfront.rule : r if r.name == "managed-common-rule-set"]).statement[0].managed_rule_group_statement[0].rule_action_override) == 0
    )
    error_message = "CommonRuleSet must pin Version_1.24 with no override (every rule stays in Block)"
  }
  assert {
    condition = (
      length(aws_wafv2_web_acl.cloudfront.data_protection_config) == 1 &&
      length(aws_wafv2_web_acl.cloudfront.data_protection_config[0].data_protection) == 3 &&
      alltrue([for dp in aws_wafv2_web_acl.cloudfront.data_protection_config[0].data_protection : dp.action == "SUBSTITUTION"]) &&
      jsonencode([for dp in aws_wafv2_web_acl.cloudfront.data_protection_config[0].data_protection : dp.field[0].field_type]) == jsonencode(["SINGLE_HEADER", "SINGLE_HEADER", "SINGLE_QUERY_ARGUMENT"]) &&
      jsonencode([for dp in aws_wafv2_web_acl.cloudfront.data_protection_config[0].data_protection : dp.field[0].field_keys]) == jsonencode([["authorization"], ["cookie"], ["plate", "file", "url", "next"]])
    )
    error_message = "CloudFront web ACL data protection must substitute the authorization and cookie headers and the plate, file, url and next query arguments"
  }
}

run "waf_alb_web_acl_and_association_contract" {
  command = apply

  assert {
    condition = (
      aws_wafv2_web_acl.alb.name == "fleetsec-staging-alb" &&
      aws_wafv2_web_acl.alb.scope == "REGIONAL" &&
      length(aws_wafv2_web_acl.alb.default_action) == 1 &&
      length(aws_wafv2_web_acl.alb.default_action[0].allow) == 1 &&
      aws_wafv2_web_acl.alb.visibility_config[0].cloudwatch_metrics_enabled == true &&
      aws_wafv2_web_acl.alb.visibility_config[0].sampled_requests_enabled == true
    )
    error_message = "ALB web ACL must be REGIONAL with default allow and metrics/sampled requests enabled"
  }
  assert {
    condition = (
      length(aws_wafv2_web_acl.alb.rule) == 3 &&
      { for r in aws_wafv2_web_acl.alb.rule : r.name => r.priority } == {
        "managed-sqli"             = 1
        "managed-known-bad-inputs" = 2
        "managed-common-rule-set"  = 3
      } &&
      alltrue([for r in aws_wafv2_web_acl.alb.rule : r.visibility_config[0].cloudwatch_metrics_enabled && r.visibility_config[0].sampled_requests_enabled])
    )
    error_message = "regional web ACL must have only the three managed rule groups (no geo, no rate limit) with explicit priorities 1..3"
  }
  assert {
    condition = (
      one([for r in aws_wafv2_web_acl.alb.rule : r if r.name == "managed-sqli"]).statement[0].managed_rule_group_statement[0].name == "AWSManagedRulesSQLiRuleSet" &&
      one([for r in aws_wafv2_web_acl.alb.rule : r if r.name == "managed-sqli"]).statement[0].managed_rule_group_statement[0].version == "Version_2.7" &&
      jsonencode(sort([for o in one([for r in aws_wafv2_web_acl.alb.rule : r if r.name == "managed-sqli"]).statement[0].managed_rule_group_statement[0].rule_action_override : o.name])) == jsonencode([
        "SQLiMultibyteEscapeBypass_BODY",
        "SQLiMultibyteEscapeBypass_HEADER",
        "SQLiMultibyteEscapeBypass_QUERYARGUMENTS",
        "SQLiMultibyteEscapeBypass_URIPATH",
      ]) &&
      one([for r in aws_wafv2_web_acl.alb.rule : r if r.name == "managed-known-bad-inputs"]).statement[0].managed_rule_group_statement[0].version == "Version_1.30" &&
      jsonencode(sort([for o in one([for r in aws_wafv2_web_acl.alb.rule : r if r.name == "managed-known-bad-inputs"]).statement[0].managed_rule_group_statement[0].rule_action_override : o.name])) == jsonencode([
        "ApacheMod_HTTP2",
        "Java4Shell_AUTHORIZATION_HEADER",
        "Java4Shell_BODY",
        "Java4Shell_HEADER",
        "Java4Shell_QUERYARGUMENTS",
        "Ruby2Shell_METHODOVERRIDE_HEADER",
        "Ruby2Shell_MULTIPARTMETHOD",
        "Ruby2Shell_MethodOverride_BODY",
      ]) &&
      one([for r in aws_wafv2_web_acl.alb.rule : r if r.name == "managed-common-rule-set"]).statement[0].managed_rule_group_statement[0].version == "Version_1.24" &&
      length(one([for r in aws_wafv2_web_acl.alb.rule : r if r.name == "managed-common-rule-set"]).statement[0].managed_rule_group_statement[0].rule_action_override) == 0 &&
      alltrue([for r in aws_wafv2_web_acl.alb.rule : length(r.override_action[0].none) == 1])
    )
    error_message = "regional web ACL must keep the same managed rule groups, versions and per-rule BLOCK overrides as the CloudFront web ACL"
  }
  assert {
    condition = (
      length(aws_wafv2_web_acl.alb.data_protection_config) == 1 &&
      length(aws_wafv2_web_acl.alb.data_protection_config[0].data_protection) == 3 &&
      alltrue([for dp in aws_wafv2_web_acl.alb.data_protection_config[0].data_protection : dp.action == "SUBSTITUTION"]) &&
      jsonencode([for dp in aws_wafv2_web_acl.alb.data_protection_config[0].data_protection : dp.field[0].field_type]) == jsonencode(["SINGLE_HEADER", "SINGLE_HEADER", "SINGLE_QUERY_ARGUMENT"]) &&
      jsonencode([for dp in aws_wafv2_web_acl.alb.data_protection_config[0].data_protection : dp.field[0].field_keys]) == jsonencode([["authorization"], ["cookie"], ["plate", "file", "url", "next"]])
    )
    error_message = "regional web ACL data protection must substitute the authorization and cookie headers and the plate, file, url and next query arguments"
  }
  assert {
    condition = (
      aws_wafv2_web_acl_association.alb.resource_arn == aws_lb.main.arn &&
      aws_wafv2_web_acl_association.alb.web_acl_arn == aws_wafv2_web_acl.alb.arn
    )
    error_message = "the regional web ACL must be associated with the internal ALB"
  }
  assert {
    condition = (
      aws_wafv2_ip_set.geo_exceptions.scope == "CLOUDFRONT" &&
      aws_wafv2_ip_set.geo_exceptions.ip_address_version == "IPV4" &&
      length(aws_wafv2_ip_set.geo_exceptions.addresses) == 0
    )
    error_message = "geo exceptions IP set must be CLOUDFRONT scope IPv4 and empty by default"
  }
}

run "waf_logging_contract" {
  command = apply

  assert {
    condition = (
      aws_cloudwatch_log_group.waf_cloudfront.name == "aws-waf-logs-fleetsec-staging-cloudfront" &&
      aws_cloudwatch_log_group.waf_cloudfront.retention_in_days == 365 &&
      aws_cloudwatch_log_group.waf_cloudfront.kms_key_id == aws_kms_key.logs.arn &&
      aws_cloudwatch_log_group.waf_alb.name == "aws-waf-logs-fleetsec-staging-alb" &&
      aws_cloudwatch_log_group.waf_alb.retention_in_days == 365 &&
      aws_cloudwatch_log_group.waf_alb.kms_key_id == aws_kms_key.logs.arn
    )
    error_message = "both WAF log groups must use the aws-waf-logs- prefix, 365 day retention and the logs CMK"
  }
  assert {
    condition = (
      one([
        for s in jsondecode(aws_kms_key.logs.policy).Statement : s.Principal.Service
        if s.Sid == "AllowCloudWatchLogsWafCloudfront"
      ]) == "logs.us-east-1.amazonaws.com" &&
      one([
        for s in jsondecode(aws_kms_key.logs.policy).Statement : s.Condition.ArnEquals["kms:EncryptionContext:aws:logs:arn"]
        if s.Sid == "AllowCloudWatchLogsWafCloudfront"
      ]) == "arn:aws:logs:us-east-1:111122223333:log-group:aws-waf-logs-fleetsec-staging-cloudfront" &&
      one([
        for s in jsondecode(aws_kms_key.logs.policy).Statement : s.Principal.Service
        if s.Sid == "AllowCloudWatchLogsWafAlb"
      ]) == "logs.us-east-1.amazonaws.com" &&
      one([
        for s in jsondecode(aws_kms_key.logs.policy).Statement : s.Condition.ArnEquals["kms:EncryptionContext:aws:logs:arn"]
        if s.Sid == "AllowCloudWatchLogsWafAlb"
      ]) == "arn:aws:logs:us-east-1:111122223333:log-group:aws-waf-logs-fleetsec-staging-alb"
    )
    error_message = "logs CMK policy must allow logs.us-east-1.amazonaws.com with the exact encryption context of each WAF log group"
  }
  assert {
    condition = (
      aws_wafv2_web_acl_logging_configuration.cloudfront.resource_arn == aws_wafv2_web_acl.cloudfront.arn &&
      jsonencode(aws_wafv2_web_acl_logging_configuration.cloudfront.log_destination_configs) == jsonencode([aws_cloudwatch_log_group.waf_cloudfront.arn]) &&
      (aws_wafv2_web_acl_logging_configuration.cloudfront.logging_filter == null || length(aws_wafv2_web_acl_logging_configuration.cloudfront.logging_filter) == 0) &&
      aws_wafv2_web_acl_logging_configuration.alb.resource_arn == aws_wafv2_web_acl.alb.arn &&
      jsonencode(aws_wafv2_web_acl_logging_configuration.alb.log_destination_configs) == jsonencode([aws_cloudwatch_log_group.waf_alb.arn]) &&
      (aws_wafv2_web_acl_logging_configuration.alb.logging_filter == null || length(aws_wafv2_web_acl_logging_configuration.alb.logging_filter) == 0)
    )
    error_message = "both web ACL logging configurations must send to their log group with no logging_filter so every inspected request is logged"
  }
  assert {
    condition = (
      jsondecode(aws_cloudwatch_log_resource_policy.waf_logs.policy_document).Statement[0].Principal.Service == "delivery.logs.amazonaws.com" &&
      jsondecode(aws_cloudwatch_log_resource_policy.waf_logs.policy_document).Statement[0].Action == ["logs:CreateLogStream", "logs:PutLogEvents"] &&
      jsondecode(aws_cloudwatch_log_resource_policy.waf_logs.policy_document).Statement[0].Resource == [
        "arn:aws:logs:us-east-1:111122223333:log-group:aws-waf-logs-fleetsec-staging-cloudfront:*",
        "arn:aws:logs:us-east-1:111122223333:log-group:aws-waf-logs-fleetsec-staging-alb:*",
      ] &&
      jsondecode(aws_cloudwatch_log_resource_policy.waf_logs.policy_document).Statement[0].Condition.StringEquals["aws:SourceAccount"] == "111122223333" &&
      jsondecode(aws_cloudwatch_log_resource_policy.waf_logs.policy_document).Statement[0].Condition.ArnLike["aws:SourceArn"] == "arn:aws:logs:us-east-1:111122223333:*"
    )
    error_message = "log resource policy must follow the official delivery.logs.amazonaws.com form restricted to both WAF log groups"
  }
}

run "accepts_valid_geo_exception" {
  command = apply

  variables {
    geo_exceptions = [{
      cidr    = "203.0.113.0/24"
      expires = "2037-01-01T00:00:00Z"
      reason  = "VPN egress during support window"
      owner   = "Kevin Avilez"
    }]
  }

  assert {
    condition     = jsonencode(aws_wafv2_ip_set.geo_exceptions.addresses) == jsonencode(["203.0.113.0/24"])
    error_message = "a valid temporary exception must be written to the CLOUDFRONT IPv4 IP set"
  }
}

run "rejects_expired_geo_exception" {
  command = plan

  variables {
    geo_exceptions = [{
      cidr    = "203.0.113.0/24"
      expires = "2020-01-01T00:00:00Z"
      reason  = "expired"
      owner   = "Kevin Avilez"
    }]
  }

  expect_failures = [var.geo_exceptions]
}

run "rejects_non_ipv4_geo_exception" {
  command = plan

  variables {
    geo_exceptions = [{
      cidr    = "2001:db8::/32"
      expires = "2037-01-01T00:00:00Z"
      reason  = "IPv6 is not supported by the IPv4 IP set"
      owner   = "Kevin Avilez"
    }]
  }

  expect_failures = [var.geo_exceptions]
}

run "rejects_bad_geo_exception_expiry_format" {
  command = plan

  variables {
    geo_exceptions = [{
      cidr    = "203.0.113.0/24"
      expires = "2037-01-01"
      reason  = "date only is not RFC 3339"
      owner   = "Kevin Avilez"
    }]
  }

  expect_failures = [var.geo_exceptions]
}

run "rejects_geo_exception_without_reason_or_owner" {
  command = plan

  variables {
    geo_exceptions = [{
      cidr    = "203.0.113.0/24"
      expires = "2037-01-01T00:00:00Z"
      reason  = "  "
      owner   = "Kevin Avilez"
    }]
  }

  expect_failures = [var.geo_exceptions]
}

# ---- CloudFront (block 4b-2b) ------------------------------------------------------------------

run "cloudfront_vpc_origin_contract" {
  command = apply

  assert {
    condition = (
      aws_cloudfront_vpc_origin.alb.vpc_origin_endpoint_config[0].arn == aws_lb.main.arn &&
      aws_cloudfront_vpc_origin.alb.vpc_origin_endpoint_config[0].name == "fleetsec-staging-alb" &&
      aws_cloudfront_vpc_origin.alb.vpc_origin_endpoint_config[0].origin_protocol_policy == "https-only" &&
      aws_cloudfront_vpc_origin.alb.vpc_origin_endpoint_config[0].https_port == 443 &&
      aws_cloudfront_vpc_origin.alb.vpc_origin_endpoint_config[0].http_port == 80 &&
      aws_cloudfront_vpc_origin.alb.vpc_origin_endpoint_config[0].origin_ssl_protocols[0].quantity == 1 &&
      jsonencode(aws_cloudfront_vpc_origin.alb.vpc_origin_endpoint_config[0].origin_ssl_protocols[0].items) == jsonencode(["TLSv1.2"])
    )
    error_message = "VPC origin must point to the internal ALB with https-only, https_port 443, the required http_port and TLSv1.2"
  }
}

run "cloudfront_distribution_and_route53_contract" {
  command = apply

  assert {
    condition = (
      aws_cloudfront_distribution.main.enabled == true &&
      aws_cloudfront_distribution.main.is_ipv6_enabled == false &&
      jsonencode(aws_cloudfront_distribution.main.aliases) == jsonencode(["app.fleetsec.example.test"]) &&
      aws_cloudfront_distribution.main.web_acl_id == aws_wafv2_web_acl.cloudfront.arn
    )
    error_message = "distribution must be enabled for the viewer alias with IPv6 disabled and the CloudFront WAF attached"
  }
  assert {
    condition = (
      length(aws_cloudfront_distribution.main.origin) == 1 &&
      length([
        for o in aws_cloudfront_distribution.main.origin : o
        if o.origin_id == "alb" &&
        o.domain_name == "origin.fleetsec.example.test" &&
        length(o.vpc_origin_config) == 1 &&
        o.vpc_origin_config[0].vpc_origin_id == aws_cloudfront_vpc_origin.alb.id
      ]) == 1
    )
    error_message = "the single origin must use origin_domain_name and the VPC origin toward the internal ALB"
  }
  assert {
    condition = (
      length(aws_cloudfront_distribution.main.viewer_certificate) == 1 &&
      aws_cloudfront_distribution.main.viewer_certificate[0].acm_certificate_arn == aws_acm_certificate_validation.viewer.certificate_arn &&
      aws_cloudfront_distribution.main.viewer_certificate[0].ssl_support_method == "sni-only" &&
      aws_cloudfront_distribution.main.viewer_certificate[0].minimum_protocol_version == "TLSv1.2_2025"
    )
    error_message = "viewer certificate must be the validated viewer ACM certificate with sni-only and TLSv1.2_2025"
  }
  assert {
    condition = (
      aws_cloudfront_distribution.main.default_cache_behavior[0].target_origin_id == "alb" &&
      aws_cloudfront_distribution.main.default_cache_behavior[0].viewer_protocol_policy == "redirect-to-https" &&
      jsonencode(sort(aws_cloudfront_distribution.main.default_cache_behavior[0].allowed_methods)) == jsonencode(["DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"]) &&
      jsonencode(sort(aws_cloudfront_distribution.main.default_cache_behavior[0].cached_methods)) == jsonencode(["GET", "HEAD"]) &&
      aws_cloudfront_distribution.main.default_cache_behavior[0].cache_policy_id == "4135ea2d-6df8-44a3-9df3-4b5a84be39ad" &&
      aws_cloudfront_distribution.main.default_cache_behavior[0].origin_request_policy_id == "b689b0a8-53d0-40ab-baf2-68738e2966ac"
    )
    error_message = "default cache behavior must redirect to HTTPS, allow the seven methods including OPTIONS, cache GET/HEAD and use the managed CachingDisabled and AllViewerExceptHostHeader policies by ID"
  }
  assert {
    condition = (
      length(aws_cloudfront_distribution.main.restrictions) == 1 &&
      length(aws_cloudfront_distribution.main.restrictions[0].geo_restriction) == 1 &&
      aws_cloudfront_distribution.main.restrictions[0].geo_restriction[0].restriction_type == "none"
    )
    error_message = "distribution geo restriction must be declared explicitly as none (geo is enforced in the WAF)"
  }
  assert {
    condition = (
      aws_route53_record.viewer_alias.zone_id == "Z0123456789ABCDEFGHIJ" &&
      aws_route53_record.viewer_alias.name == "app.fleetsec.example.test" &&
      aws_route53_record.viewer_alias.type == "A" &&
      length(aws_route53_record.viewer_alias.alias) == 1 &&
      aws_route53_record.viewer_alias.alias[0].name == "d111111abcdef8.cloudfront.net" &&
      aws_route53_record.viewer_alias.alias[0].zone_id == "Z2FDTNDATAQYW2" &&
      aws_route53_record.viewer_alias.alias[0].evaluate_target_health == false
    )
    error_message = "viewer alias must be an IPv4 A alias to the distribution in the supplied hosted zone with evaluate_target_health false"
  }
  assert {
    condition = (
      alltrue([
        for r in [aws_route53_record.viewer_validation, aws_route53_record.origin_validation, aws_route53_record.viewer_alias] : r.type != "AAAA"
      ]) &&
      length([
        for r in [aws_route53_record.viewer_validation, aws_route53_record.origin_validation, aws_route53_record.viewer_alias] :
        r if r.name == "origin.fleetsec.example.test" || r.name == "origin.fleetsec.example.test."
      ]) == 0
    )
    error_message = "no AAAA record and no DNS record toward the ALB or origin_domain_name may exist"
  }
}

run "accepts_host_geo_exception_32" {
  command = apply

  variables {
    geo_exceptions = [{
      cidr    = "203.0.113.7/32"
      expires = "2037-01-01T00:00:00Z"
      reason  = "VPN egress host during support window"
      owner   = "Kevin Avilez"
    }]
  }

  assert {
    condition     = jsonencode(aws_wafv2_ip_set.geo_exceptions.addresses) == jsonencode(["203.0.113.7/32"])
    error_message = "a valid temporary /32 host exception must be written to the CLOUDFRONT IPv4 IP set"
  }
}

run "rejects_geo_exception_slash_0" {
  command = plan

  variables {
    geo_exceptions = [{
      cidr    = "0.0.0.0/0"
      expires = "2037-01-01T00:00:00Z"
      reason  = "would disable geo restriction for everyone"
      owner   = "Kevin Avilez"
    }]
  }

  expect_failures = [var.geo_exceptions]
}

run "rejects_geo_exception_slash_16" {
  command = plan

  variables {
    geo_exceptions = [{
      cidr    = "203.0.113.0/16"
      expires = "2037-01-01T00:00:00Z"
      reason  = "broader than a temporary per-IP exception"
      owner   = "Kevin Avilez"
    }]
  }

  expect_failures = [var.geo_exceptions]
}

# ---- Block 4c: SNS alerts, CloudTrail log delivery and metric alarms --------------------------

run "sns_security_alerts_topic_and_subscription" {
  command = apply

  assert {
    condition     = aws_sns_topic.security_alerts.name == "fleetsec-staging-security-alerts"
    error_message = "security alerts topic name must include the module prefix"
  }
  assert {
    condition     = aws_sns_topic.security_alerts.kms_master_key_id == aws_kms_key.alerts.arn
    error_message = "security alerts topic must be encrypted with the dedicated alerts CMK"
  }
  assert {
    condition     = aws_sns_topic.security_alerts.kms_master_key_id != aws_kms_key.logs.arn
    error_message = "security alerts topic must not use the logs CMK"
  }
  assert {
    condition = (
      aws_sns_topic_subscription.security_alerts_email.topic_arn == "arn:aws:sns:us-east-1:111122223333:fleetsec-staging-security-alerts" &&
      aws_sns_topic_subscription.security_alerts_email.protocol == "email" &&
      aws_sns_topic_subscription.security_alerts_email.endpoint == "security-alerts@example.com"
    )
    error_message = "security alerts topic must subscribe the validated security_alert_email by email"
  }
}

run "sns_security_alerts_topic_policy" {
  command = apply

  assert {
    condition     = jsondecode(aws_sns_topic_policy.security_alerts.policy).Statement != null && length(jsondecode(aws_sns_topic_policy.security_alerts.policy).Statement) == 3
    error_message = "topic policy must have exactly the owning-account administration, CloudWatch and central EventBridge statements"
  }
  assert {
    condition = one([
      for s in jsondecode(aws_sns_topic_policy.security_alerts.policy).Statement : s.Principal.AWS
      if s.Sid == "AllowOwningAccountTopicAdministration"
    ]) == "arn:aws:iam::111122223333:root"
    error_message = "topic administration must remain with the owning account root"
  }
  assert {
    condition = (
      one([
        for s in jsondecode(aws_sns_topic_policy.security_alerts.policy).Statement : s
        if s.Sid == "AllowOwningAccountTopicAdministration"
      ]).Resource == "arn:aws:sns:us-east-1:111122223333:fleetsec-staging-security-alerts" &&
      !contains(one([
        for s in jsondecode(aws_sns_topic_policy.security_alerts.policy).Statement : s.Action
        if s.Sid == "AllowOwningAccountTopicAdministration"
      ]), "sns:Publish")
    )
    error_message = "owning-account administration must target the topic and must not include sns:Publish"
  }
  assert {
    condition = length([
      for s in jsondecode(aws_sns_topic_policy.security_alerts.policy).Statement : s
      if contains(try(s.Action, []), "sns:Publish")
    ]) == 2
    error_message = "sns:Publish must be granted only by the two service statements"
  }
  assert {
    condition = (
      one([
        for s in jsondecode(aws_sns_topic_policy.security_alerts.policy).Statement : s
        if s.Sid == "AllowCloudWatchAlarmsPublish"
      ]).Principal.Service == "cloudwatch.amazonaws.com" &&
      one([
        for s in jsondecode(aws_sns_topic_policy.security_alerts.policy).Statement : s.Action
        if s.Sid == "AllowCloudWatchAlarmsPublish"
      ]) == ["sns:Publish"]
    )
    error_message = "CloudWatch alarm statement must be sns:Publish only for cloudwatch.amazonaws.com"
  }
  assert {
    condition = (
      one([
        for s in jsondecode(aws_sns_topic_policy.security_alerts.policy).Statement : s.Condition.StringEquals["aws:SourceAccount"]
        if s.Sid == "AllowCloudWatchAlarmsPublish"
      ]) == "111122223333" &&
      jsonencode(sort(one([
        for s in jsondecode(aws_sns_topic_policy.security_alerts.policy).Statement : s.Condition.ArnEquals["aws:SourceArn"]
        if s.Sid == "AllowCloudWatchAlarmsPublish"
        ]))) == jsonencode(sort([
        "arn:aws:cloudwatch:us-east-1:111122223333:alarm:fleetsec-staging-cloudwatch-1-root-login-alarm",
        "arn:aws:cloudwatch:us-east-1:111122223333:alarm:fleetsec-staging-cloudwatch-4-iam-policy-changes-alarm",
        "arn:aws:cloudwatch:us-east-1:111122223333:alarm:fleetsec-staging-cloudwatch-10-security-group-changes-alarm",
        "arn:aws:cloudwatch:us-east-1:111122223333:alarm:fleetsec-staging-disable-key-rotation-alarm",
      ]))
    )
    error_message = "CloudWatch alarm statement must be limited by aws:SourceAccount and the four alarm ARNs"
  }
  assert {
    condition = (
      one([
        for s in jsondecode(aws_sns_topic_policy.security_alerts.policy).Statement : s
        if s.Sid == "AllowCentralEventBridgeRulePublish"
      ]).Principal.Service == "events.amazonaws.com" &&
      one([
        for s in jsondecode(aws_sns_topic_policy.security_alerts.policy).Statement : s.Action
        if s.Sid == "AllowCentralEventBridgeRulePublish"
      ]) == ["sns:Publish"] &&
      one([
        for s in jsondecode(aws_sns_topic_policy.security_alerts.policy).Statement : s.Condition.StringEquals["aws:SourceAccount"]
        if s.Sid == "AllowCentralEventBridgeRulePublish"
      ]) == "111122223333" &&
      one([
        for s in jsondecode(aws_sns_topic_policy.security_alerts.policy).Statement : s.Condition.ArnEquals["aws:SourceArn"]
        if s.Sid == "AllowCentralEventBridgeRulePublish"
      ]) == "arn:aws:events:us-east-1:111122223333:rule/fleetsec-staging-guardduty-high-alerts"
    )
    error_message = "EventBridge statement must be sns:Publish only for events.amazonaws.com limited by SourceAccount and the central rule ARN"
  }
}

run "kms_logs_new_statements_and_existing_intact" {
  command = apply

  assert {
    condition = (
      one([
        for s in jsondecode(aws_kms_key.logs.policy).Statement : s
        if s.Sid == "AllowCloudWatchLogsCloudTrail"
      ]).Principal.Service == "logs.us-east-1.amazonaws.com" &&
      one([
        for s in jsondecode(aws_kms_key.logs.policy).Statement : s.Condition.ArnEquals["kms:EncryptionContext:aws:logs:arn"]
        if s.Sid == "AllowCloudWatchLogsCloudTrail"
      ]) == "arn:aws:logs:us-east-1:111122223333:log-group:/fleetsec-staging/cloudtrail" &&
      one([
        for s in jsondecode(aws_kms_key.logs.policy).Statement : s.Action
        if s.Sid == "AllowCloudWatchLogsCloudTrail"
        ]) == [
        "kms:Encrypt",
        "kms:Decrypt",
        "kms:ReEncryptFrom",
        "kms:ReEncryptTo",
        "kms:GenerateDataKey",
        "kms:GenerateDataKeyWithoutPlaintext",
        "kms:DescribeKey",
      ]
    )
    error_message = "logs key policy must add the CloudTrail log group CloudWatch Logs statement with the exact encryption context"
  }
  assert {
    condition = (
      length(jsondecode(aws_kms_key.logs.policy).Statement) == 10 &&
      alltrue([
        for sid in [
          "KeyAdministration",
          "AllowCloudWatchLogsService",
          "AllowFlowLogsRole",
          "AllowCloudWatchLogsRds",
          "AllowCloudWatchLogsEcsApp",
          "AllowCloudWatchLogsEcsExec",
          "AllowCloudWatchLogsWafCloudfront",
          "AllowCloudWatchLogsWafAlb",
          "AllowEcsExecutionRoleLogs",
          "AllowCloudWatchLogsCloudTrail",
          ] : length([
            for s in jsondecode(aws_kms_key.logs.policy).Statement : s if s.Sid == sid
        ]) == 1
      ])
    )
    error_message = "existing logs key policy statements must remain unchanged"
  }
  assert {
    condition = length([
      for s in jsondecode(aws_kms_key.logs.policy).Statement :
      s if contains(try(keys(s.Principal), []), "Service") && contains(["cloudwatch.amazonaws.com", "events.amazonaws.com"], try(s.Principal.Service, ""))
    ]) == 0
    error_message = "logs CMK must no longer contain cloudwatch.amazonaws.com or events.amazonaws.com statements"
  }
}

run "kms_alerts_key_policy_rotation_and_alias" {
  command = apply

  assert {
    condition     = length(jsondecode(aws_kms_key.alerts.policy).Statement) == 3
    error_message = "alerts CMK key policy must contain exactly the administration statement and the two service statements"
  }
  assert {
    condition = (
      length([
        for s in jsondecode(aws_kms_key.alerts.policy).Statement : s
        if s.Sid == "KeyAdministration4c"
      ]) == 1 &&
      one([
        for s in jsondecode(aws_kms_key.alerts.policy).Statement : s
        if s.Sid == "KeyAdministration4c"
      ]).Effect == "Allow" &&
      one([
        for s in jsondecode(aws_kms_key.alerts.policy).Statement : s
        if s.Sid == "KeyAdministration4c"
      ]).Principal.AWS == "arn:aws:iam::111122223333:root" &&
      one([
        for s in jsondecode(aws_kms_key.alerts.policy).Statement : s
        if s.Sid == "KeyAdministration4c"
      ]).Action == "kms:*" &&
      one([
        for s in jsondecode(aws_kms_key.alerts.policy).Statement : s
        if s.Sid == "KeyAdministration4c"
      ]).Resource == "*"
    )
    error_message = "alerts CMK must keep the module key administration statement scoped to the account root"
  }
  assert {
    condition = (
      one([
        for s in jsondecode(aws_kms_key.alerts.policy).Statement : s
        if s.Sid == "AllowCloudWatchAlarmsSnsPublish"
      ]).Effect == "Allow" &&
      one([
        for s in jsondecode(aws_kms_key.alerts.policy).Statement : s
        if s.Sid == "AllowCloudWatchAlarmsSnsPublish"
      ]).Principal.Service == "cloudwatch.amazonaws.com" &&
      jsonencode(sort(one([
        for s in jsondecode(aws_kms_key.alerts.policy).Statement : s.Action
        if s.Sid == "AllowCloudWatchAlarmsSnsPublish"
      ]))) == jsonencode(sort(["kms:GenerateDataKey*", "kms:Decrypt"])) &&
      one([
        for s in jsondecode(aws_kms_key.alerts.policy).Statement : s.Resource
        if s.Sid == "AllowCloudWatchAlarmsSnsPublish"
      ]) == "*" &&
      one([
        for s in jsondecode(aws_kms_key.alerts.policy).Statement : s.Condition.StringEquals["aws:SourceAccount"]
        if s.Sid == "AllowCloudWatchAlarmsSnsPublish"
      ]) == "111122223333" &&
      jsonencode(sort(one([
        for s in jsondecode(aws_kms_key.alerts.policy).Statement : s.Condition.ArnEquals["aws:SourceArn"]
        if s.Sid == "AllowCloudWatchAlarmsSnsPublish"
        ]))) == jsonencode(sort([
        "arn:aws:cloudwatch:us-east-1:111122223333:alarm:fleetsec-staging-cloudwatch-1-root-login-alarm",
        "arn:aws:cloudwatch:us-east-1:111122223333:alarm:fleetsec-staging-cloudwatch-4-iam-policy-changes-alarm",
        "arn:aws:cloudwatch:us-east-1:111122223333:alarm:fleetsec-staging-cloudwatch-10-security-group-changes-alarm",
        "arn:aws:cloudwatch:us-east-1:111122223333:alarm:fleetsec-staging-disable-key-rotation-alarm",
      ]))
    )
    error_message = "alerts CMK must allow cloudwatch.amazonaws.com kms:GenerateDataKey* and kms:Decrypt limited by SourceAccount and the four alarm ARNs"
  }
  assert {
    condition = (
      one([
        for s in jsondecode(aws_kms_key.alerts.policy).Statement : s
        if s.Sid == "AllowEventBridgeSnsPublish"
      ]).Effect == "Allow" &&
      one([
        for s in jsondecode(aws_kms_key.alerts.policy).Statement : s
        if s.Sid == "AllowEventBridgeSnsPublish"
      ]).Principal.Service == "events.amazonaws.com" &&
      jsonencode(sort(one([
        for s in jsondecode(aws_kms_key.alerts.policy).Statement : s.Action
        if s.Sid == "AllowEventBridgeSnsPublish"
      ]))) == jsonencode(sort(["kms:GenerateDataKey*", "kms:Decrypt"])) &&
      one([
        for s in jsondecode(aws_kms_key.alerts.policy).Statement : s.Resource
        if s.Sid == "AllowEventBridgeSnsPublish"
      ]) == "*" &&
      alltrue([
        for s in jsondecode(aws_kms_key.alerts.policy).Statement : try(s.Condition, null) == null
        if s.Sid == "AllowEventBridgeSnsPublish"
      ])
    )
    error_message = "alerts CMK must allow events.amazonaws.com kms:GenerateDataKey* and kms:Decrypt without SourceAccount, SourceArn or SourceOrgID conditions"
  }
  assert {
    condition = (
      aws_kms_key.alerts.enable_key_rotation == true &&
      aws_kms_alias.alerts.target_key_id == aws_kms_key.alerts.key_id &&
      aws_kms_alias.alerts.name == "alias/fleetsec-staging-alerts"
    )
    error_message = "alerts CMK must enable annual rotation and its deterministic alias must target its key_id"
  }
  assert {
    condition = (
      aws_sns_topic.security_alerts.kms_master_key_id == aws_kms_key.alerts.arn &&
      aws_sns_topic.security_alerts.kms_master_key_id != aws_kms_key.logs.arn
    )
    error_message = "security alerts topic must use the dedicated alerts CMK and not the logs CMK"
  }
}

run "cloudtrail_cloudwatch_logs_integration" {
  command = apply

  assert {
    condition = (
      aws_cloudwatch_log_group.cloudtrail.name == "/fleetsec-staging/cloudtrail" &&
      aws_cloudwatch_log_group.cloudtrail.retention_in_days == 365 &&
      aws_cloudwatch_log_group.cloudtrail.kms_key_id == "arn:aws:kms:us-east-1:111122223333:key/22222222-2222-2222-2222-222222222222"
    )
    error_message = "CloudTrail log group must be encrypted with the logs CMK and retain logs 365 days"
  }
  assert {
    condition = (
      aws_cloudtrail.main.cloud_watch_logs_group_arn == "arn:aws:logs:us-east-1:111122223333:log-group:/fleetsec-staging/cloudtrail:*" &&
      aws_cloudtrail.main.cloud_watch_logs_role_arn == "arn:aws:iam::111122223333:role/fleetsec-staging-cloudtrail-logs"
    )
    error_message = "CloudTrail must deliver to the CloudTrail log group with the :* suffix through the dedicated role"
  }
  assert {
    condition = (
      aws_cloudtrail.main.include_global_service_events == true &&
      try(length(aws_cloudtrail.main.event_selector), 0) == 0 &&
      aws_cloudtrail.main.is_multi_region_trail == true &&
      aws_cloudtrail.main.enable_log_file_validation == true
    )
    error_message = "CloudTrail must capture global services with basic selectors absent and be multi-region with log file validation"
  }
  assert {
    condition = (
      length(aws_cloudtrail.main.advanced_event_selector) == 2 &&
      anytrue([
        for sel in aws_cloudtrail.main.advanced_event_selector :
        length(sel.field_selector) == 1 &&
        alltrue([
          for f in sel.field_selector :
          f.field == "eventCategory" && toset(f.equals) == toset(["Management"])
        ])
      ]) &&
      alltrue([
        for sel in aws_cloudtrail.main.advanced_event_selector :
        alltrue([for f in sel.field_selector : f.field != "readOnly"])
      ])
    )
    error_message = "CloudTrail must keep a management selector with eventCategory Management and no readOnly selector (read+write management events)"
  }
  assert {
    condition = anytrue([
      for sel in aws_cloudtrail.main.advanced_event_selector :
      length([
        for f in sel.field_selector : f if
        f.field == "eventCategory" && toset(f.equals) == toset(["Data"])
      ]) == 1 &&
      length([
        for f in sel.field_selector : f if
        f.field == "resources.type" && toset(f.equals) == toset(["AWS::S3::Object"])
      ]) == 1 &&
      length([
        for f in sel.field_selector : f if
        f.field == "eventName" && toset(f.equals) == toset(["GetObject"])
      ]) == 1 &&
      length([
        for f in sel.field_selector : f if
        f.field == "resources.ARN" && toset(f.not_starts_with) == toset(["arn:aws:s3:::fleetsec-staging-logs/"])
      ]) == 1
    ])
    error_message = "CloudTrail must log S3 GetObject data events excluding the exact trail logs bucket ARN with trailing slash"
  }
}

run "cloudtrail_logs_role_and_policy" {
  command = apply

  assert {
    condition = (
      one([
        for s in jsondecode(aws_iam_role.cloudtrail_logs.assume_role_policy).Statement : s.Principal.Service
      ]) == "cloudtrail.amazonaws.com" &&
      one([
        for s in jsondecode(aws_iam_role.cloudtrail_logs.assume_role_policy).Statement : s.Action
      ]) == "sts:AssumeRole"
    )
    error_message = "CloudTrail role must trust cloudtrail.amazonaws.com with sts:AssumeRole"
  }
  assert {
    condition = (
      one([
        for s in jsondecode(aws_iam_role.cloudtrail_logs.assume_role_policy).Statement : s.Condition.StringEquals["aws:SourceAccount"]
      ]) == "111122223333" &&
      one([
        for s in jsondecode(aws_iam_role.cloudtrail_logs.assume_role_policy).Statement : s.Condition.ArnEquals["aws:SourceArn"]
      ]) == "arn:aws:cloudtrail:us-east-1:111122223333:trail/fleetsec-staging-trail"
    )
    error_message = "CloudTrail role trust must be limited by the owning account and the trail ARN"
  }
  assert {
    condition = (
      one([
        for s in jsondecode(aws_iam_role_policy.cloudtrail_logs.policy).Statement : s
        if s.Sid == "AllowCloudTrailLogWrites"
      ]).Action == ["logs:CreateLogStream", "logs:PutLogEvents"] &&
      one([
        for s in jsondecode(aws_iam_role_policy.cloudtrail_logs.policy).Statement : s.Resource
        if s.Sid == "AllowCloudTrailLogWrites"
        ]) == [
        "arn:aws:logs:us-east-1:111122223333:log-group:/fleetsec-staging/cloudtrail",
        "arn:aws:logs:us-east-1:111122223333:log-group:/fleetsec-staging/cloudtrail:log-stream:*",
      ]
    )
    error_message = "CloudTrail role policy must allow only log stream creation and event writes on this log group and its streams"
  }
}

run "security_metric_filters_exact_contracts" {
  command = apply

  assert {
    condition = (
      aws_cloudwatch_log_metric_filter.root_login.name == "fleetsec-staging-cloudwatch-1-root-login" &&
      aws_cloudwatch_log_metric_filter.root_login.log_group_name == "/fleetsec-staging/cloudtrail" &&
      aws_cloudwatch_log_metric_filter.root_login.pattern == "{$.userIdentity.type=\"Root\" && $.userIdentity.invokedBy NOT EXISTS && $.eventType !=\"AwsServiceEvent\"}" &&
      aws_cloudwatch_log_metric_filter.root_login.metric_transformation[0].name == "fleetsec-staging-root-login-events" &&
      aws_cloudwatch_log_metric_filter.root_login.metric_transformation[0].namespace == "LogMetrics" &&
      aws_cloudwatch_log_metric_filter.root_login.metric_transformation[0].value == "1" &&
      aws_cloudwatch_log_metric_filter.root_login.metric_transformation[0].default_value == "0"
    )
    error_message = "root login metric filter must match CloudWatch.1 exact pattern and LogMetrics 1/0 values"
  }
  assert {
    condition = (
      aws_cloudwatch_log_metric_filter.iam_policy_changes.name == "fleetsec-staging-cloudwatch-4-iam-policy-changes" &&
      aws_cloudwatch_log_metric_filter.iam_policy_changes.log_group_name == "/fleetsec-staging/cloudtrail" &&
      aws_cloudwatch_log_metric_filter.iam_policy_changes.pattern == "{($.eventSource=iam.amazonaws.com) && (($.eventName=DeleteGroupPolicy) || ($.eventName=DeleteRolePolicy) || ($.eventName=DeleteUserPolicy) || ($.eventName=PutGroupPolicy) || ($.eventName=PutRolePolicy) || ($.eventName=PutUserPolicy) || ($.eventName=CreatePolicy) || ($.eventName=DeletePolicy) || ($.eventName=CreatePolicyVersion) || ($.eventName=DeletePolicyVersion) || ($.eventName=AttachRolePolicy) || ($.eventName=DetachRolePolicy) || ($.eventName=AttachUserPolicy) || ($.eventName=DetachUserPolicy) || ($.eventName=AttachGroupPolicy) || ($.eventName=DetachGroupPolicy))}" &&
      aws_cloudwatch_log_metric_filter.iam_policy_changes.metric_transformation[0].name == "fleetsec-staging-iam-policy-changes-events" &&
      aws_cloudwatch_log_metric_filter.iam_policy_changes.metric_transformation[0].namespace == "LogMetrics" &&
      aws_cloudwatch_log_metric_filter.iam_policy_changes.metric_transformation[0].value == "1" &&
      aws_cloudwatch_log_metric_filter.iam_policy_changes.metric_transformation[0].default_value == "0"
    )
    error_message = "IAM policy changes metric filter must match CloudWatch.4 AWS pattern exactly"
  }
  assert {
    condition = (
      aws_cloudwatch_log_metric_filter.security_group_changes.name == "fleetsec-staging-cloudwatch-10-security-group-changes" &&
      aws_cloudwatch_log_metric_filter.security_group_changes.log_group_name == "/fleetsec-staging/cloudtrail" &&
      aws_cloudwatch_log_metric_filter.security_group_changes.pattern == "{($.eventName=AuthorizeSecurityGroupIngress) || ($.eventName=AuthorizeSecurityGroupEgress) || ($.eventName=RevokeSecurityGroupIngress) || ($.eventName=RevokeSecurityGroupEgress) || ($.eventName=CreateSecurityGroup) || ($.eventName=DeleteSecurityGroup)}" &&
      aws_cloudwatch_log_metric_filter.security_group_changes.metric_transformation[0].name == "fleetsec-staging-security-group-changes-events" &&
      aws_cloudwatch_log_metric_filter.security_group_changes.metric_transformation[0].namespace == "LogMetrics" &&
      aws_cloudwatch_log_metric_filter.security_group_changes.metric_transformation[0].value == "1" &&
      aws_cloudwatch_log_metric_filter.security_group_changes.metric_transformation[0].default_value == "0"
    )
    error_message = "security group changes metric filter must match CloudWatch.10 exact pattern"
  }
  assert {
    condition = (
      aws_cloudwatch_log_metric_filter.disable_key_rotation.name == "fleetsec-staging-disable-key-rotation" &&
      aws_cloudwatch_log_metric_filter.disable_key_rotation.log_group_name == "/fleetsec-staging/cloudtrail" &&
      aws_cloudwatch_log_metric_filter.disable_key_rotation.pattern == "{($.eventSource=kms.amazonaws.com) && ($.eventName=DisableKeyRotation)}" &&
      aws_cloudwatch_log_metric_filter.disable_key_rotation.metric_transformation[0].name == "fleetsec-staging-disable-key-rotation-events" &&
      aws_cloudwatch_log_metric_filter.disable_key_rotation.metric_transformation[0].namespace == "LogMetrics" &&
      aws_cloudwatch_log_metric_filter.disable_key_rotation.metric_transformation[0].value == "1" &&
      aws_cloudwatch_log_metric_filter.disable_key_rotation.metric_transformation[0].default_value == "0"
    )
    error_message = "DisableKeyRotation metric filter must use kms.amazonaws.com DisableKeyRotation and LogMetrics 1/0 values"
  }
}

run "security_metric_alarms_exact_contracts" {
  command = apply

  assert {
    condition = alltrue([
      for alarm in [
        aws_cloudwatch_metric_alarm.root_login,
        aws_cloudwatch_metric_alarm.iam_policy_changes,
        aws_cloudwatch_metric_alarm.security_group_changes,
        aws_cloudwatch_metric_alarm.disable_key_rotation,
        ] : (
        alarm.namespace == "LogMetrics" &&
        alarm.statistic == "Sum" &&
        alarm.period == 300 &&
        alarm.evaluation_periods == 1 &&
        alarm.threshold == 1 &&
        alarm.comparison_operator == "GreaterThanOrEqualToThreshold" &&
        alarm.treat_missing_data == "notBreaching" &&
        length(alarm.alarm_actions) == 1 &&
        contains(alarm.alarm_actions, "arn:aws:sns:us-east-1:111122223333:fleetsec-staging-security-alerts")
      )
    ])
    error_message = "all four alarms must use LogMetrics, Sum, 300 s, threshold 1, GreaterThanOrEqualToThreshold, notBreaching and the alerts topic action"
  }
  assert {
    condition = (
      aws_cloudwatch_metric_alarm.root_login.alarm_name == "fleetsec-staging-cloudwatch-1-root-login-alarm" &&
      aws_cloudwatch_metric_alarm.root_login.metric_name == "fleetsec-staging-root-login-events" &&
      aws_cloudwatch_metric_alarm.iam_policy_changes.alarm_name == "fleetsec-staging-cloudwatch-4-iam-policy-changes-alarm" &&
      aws_cloudwatch_metric_alarm.iam_policy_changes.metric_name == "fleetsec-staging-iam-policy-changes-events" &&
      aws_cloudwatch_metric_alarm.security_group_changes.alarm_name == "fleetsec-staging-cloudwatch-10-security-group-changes-alarm" &&
      aws_cloudwatch_metric_alarm.security_group_changes.metric_name == "fleetsec-staging-security-group-changes-events" &&
      aws_cloudwatch_metric_alarm.disable_key_rotation.alarm_name == "fleetsec-staging-disable-key-rotation-alarm" &&
      aws_cloudwatch_metric_alarm.disable_key_rotation.metric_name == "fleetsec-staging-disable-key-rotation-events"
    )
    error_message = "each alarm and metric must carry the module prefix and its control"
  }
}

run "rejects_invalid_security_alert_email" {
  command = plan

  variables {
    security_alert_email = "not-an-email"
  }

  expect_failures = [var.security_alert_email]
}

run "rejects_security_alert_email_with_consecutive_dots" {
  command = plan

  variables {
    security_alert_email = "alerts..ops@example.com"
  }

  expect_failures = [var.security_alert_email]
}

# ---- Block 4c: AWS Config and Security Hub ---------------------------------------------------

run "aws_config_recorder_and_delivery_channel" {
  command = apply

  assert {
    condition = (
      aws_iam_service_linked_role.config.aws_service_name == "config.amazonaws.com" &&
      length([aws_iam_service_linked_role.config]) == 1
    )
    error_message = "AWS Config must use one service-linked role created for config.amazonaws.com"
  }
  assert {
    condition = (
      aws_config_configuration_recorder.main.name == "fleetsec-staging-config" &&
      aws_config_configuration_recorder.main.role_arn == "arn:aws:iam::111122223333:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig" &&
      length(aws_config_configuration_recorder.main.recording_group) == 1 &&
      aws_config_configuration_recorder.main.recording_group[0].all_supported == true &&
      aws_config_configuration_recorder.main.recording_group[0].include_global_resource_types == true
    )
    error_message = "Config recorder must use the service-linked role and record all supported resource types including global resources"
  }
  assert {
    condition = (
      aws_config_delivery_channel.main.name == "fleetsec-staging-config" &&
      aws_config_delivery_channel.main.s3_bucket_name == "fleetsec-staging-logs" &&
      aws_config_delivery_channel.main.s3_key_prefix == "config" &&
      aws_config_delivery_channel.main.s3_kms_key_arn == "arn:aws:kms:us-east-1:111122223333:key/11111111-1111-1111-1111-111111111111"
    )
    error_message = "Config delivery channel must write to the dedicated logs bucket prefix encrypted with the S3 CMK"
  }
  assert {
    condition = (
      aws_config_configuration_recorder_status.main.name == "fleetsec-staging-config" &&
      aws_config_configuration_recorder_status.main.is_enabled == true
    )
    error_message = "Config configuration recorder must be enabled"
  }
}

run "aws_config_managed_rules" {
  command = apply

  assert {
    condition = alltrue([
      for rule in [
        aws_config_config_rule.cloudtrail_enabled,
        aws_config_config_rule.encrypted_volumes,
        aws_config_config_rule.guardduty_enabled_centralized,
        aws_config_config_rule.s3_bucket_public_read_prohibited,
        aws_config_config_rule.iam_password_policy,
        aws_config_config_rule.root_account_mfa_enabled,
        aws_config_config_rule.iam_root_access_key_check,
      ] : rule.source[0].owner == "AWS"
    ])
    error_message = "all AWS Config rules must be AWS managed rules"
  }
  assert {
    condition = (
      aws_config_config_rule.cloudtrail_enabled.source[0].source_identifier == "CLOUD_TRAIL_ENABLED" &&
      aws_config_config_rule.encrypted_volumes.source[0].source_identifier == "ENCRYPTED_VOLUMES" &&
      aws_config_config_rule.guardduty_enabled_centralized.source[0].source_identifier == "GUARDDUTY_ENABLED_CENTRALIZED" &&
      aws_config_config_rule.s3_bucket_public_read_prohibited.source[0].source_identifier == "S3_BUCKET_PUBLIC_READ_PROHIBITED" &&
      aws_config_config_rule.iam_password_policy.source[0].source_identifier == "IAM_PASSWORD_POLICY" &&
      aws_config_config_rule.root_account_mfa_enabled.source[0].source_identifier == "ROOT_ACCOUNT_MFA_ENABLED" &&
      aws_config_config_rule.iam_root_access_key_check.source[0].source_identifier == "IAM_ROOT_ACCESS_KEY_CHECK"
    )
    error_message = "the seven AWS Config managed rule identifiers must match the ficha"
  }
  assert {
    condition = jsondecode(aws_config_config_rule.iam_password_policy.input_parameters) == {
      MaxPasswordAge             = 90
      MinimumPasswordLength      = 14
      PasswordReusePrevention    = 24
      RequireLowercaseCharacters = true
      RequireNumbers             = true
      RequireSymbols             = true
      RequireUppercaseCharacters = true
    }
    error_message = "IAM_PASSWORD_POLICY parameters must match the IAM account password policy (14, 90, 24 and character requirements)"
  }
  assert {
    condition = alltrue([
      for rule in [
        aws_config_config_rule.cloudtrail_enabled,
        aws_config_config_rule.encrypted_volumes,
        aws_config_config_rule.guardduty_enabled_centralized,
        aws_config_config_rule.s3_bucket_public_read_prohibited,
        aws_config_config_rule.root_account_mfa_enabled,
        aws_config_config_rule.iam_root_access_key_check,
      ] : try(rule.input_parameters, null) == null || try(rule.input_parameters, "") == ""
    ])
    error_message = "rules other than IAM_PASSWORD_POLICY must not declare input parameters"
  }
}

run "aws_config_bucket_and_key_policies" {
  command = apply

  assert {
    condition     = length(jsondecode(aws_s3_bucket_policy.logs.policy).Statement) == 8
    error_message = "logs bucket policy must keep the five existing statements and add the three Config statements"
  }
  assert {
    condition = alltrue([
      for sid in [
        "AWSConfigBucketPermissionsCheck",
        "AWSConfigBucketExistenceCheck",
        "AWSConfigBucketDelivery",
        ] : length([
          for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement : s
          if s.Sid == sid && s.Principal.Service == "config.amazonaws.com"
      ]) == 1
    ])
    error_message = "bucket policy must include the three official config.amazonaws.com statements"
  }
  assert {
    condition = (
      one([
        for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement : s
        if s.Sid == "AWSConfigBucketPermissionsCheck"
      ]).Action == "s3:GetBucketAcl" &&
      one([
        for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement : s.Action
        if s.Sid == "AWSConfigBucketPermissionsCheck"
      ]) == "s3:GetBucketAcl" &&
      one([
        for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement : s.Condition.StringEquals["aws:SourceAccount"]
        if s.Sid == "AWSConfigBucketPermissionsCheck"
      ]) == "111122223333"
    )
    error_message = "Config bucket ACL check must be s3:GetBucketAcl on the bucket limited by aws:SourceAccount"
  }
  assert {
    condition = (
      one([
        for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement : s.Resource
        if s.Sid == "AWSConfigBucketExistenceCheck"
      ]) == "arn:aws:s3:::fleetsec-staging-logs" &&
      one([
        for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement : s.Action
        if s.Sid == "AWSConfigBucketExistenceCheck"
      ]) == "s3:ListBucket"
    )
    error_message = "Config bucket existence check must be s3:ListBucket on the logs bucket"
  }
  assert {
    condition = (
      one([
        for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement : s.Resource
        if s.Sid == "AWSConfigBucketDelivery"
      ]) == "arn:aws:s3:::fleetsec-staging-logs/config/AWSLogs/111122223333/Config/*" &&
      one([
        for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement : s.Condition.StringEquals
        if s.Sid == "AWSConfigBucketDelivery"
        ]) == {
        "aws:SourceAccount" = "111122223333"
        "s3:x-amz-acl"      = "bucket-owner-full-control"
      }
    )
    error_message = "Config delivery write must target the dedicated prefix and require bucket-owner-full-control plus aws:SourceAccount"
  }
  assert {
    condition = (
      one([
        for s in jsondecode(aws_kms_key.s3.policy).Statement : s
        if s.Sid == "AllowAwsConfigDelivery"
      ]).Principal.Service == "config.amazonaws.com" &&
      jsonencode(sort(one([
        for s in jsondecode(aws_kms_key.s3.policy).Statement : s.Action
        if s.Sid == "AllowAwsConfigDelivery"
      ]))) == jsonencode(sort(["kms:Decrypt", "kms:GenerateDataKey"])) &&
      one([
        for s in jsondecode(aws_kms_key.s3.policy).Statement : s.Resource
        if s.Sid == "AllowAwsConfigDelivery"
      ]) == "*" &&
      one([
        for s in jsondecode(aws_kms_key.s3.policy).Statement : s.Condition.StringEquals["aws:SourceAccount"]
        if s.Sid == "AllowAwsConfigDelivery"
      ]) == "111122223333" &&
      keys(one([
        for s in jsondecode(aws_kms_key.s3.policy).Statement : s
        if s.Sid == "AllowAwsConfigDelivery"
      ]).Condition) == ["StringEquals"] &&
      keys(one([
        for s in jsondecode(aws_kms_key.s3.policy).Statement : s
        if s.Sid == "AllowAwsConfigDelivery"
      ]).Condition.StringEquals) == ["aws:SourceAccount"] &&
      alltrue([
        for sid in [
          "KeyAdministration",
          "AllowCloudTrailEncryptLogs",
          "AllowCloudTrailDecryptLogs",
          "AllowCloudTrailDescribeKey",
          "AllowVendedLogsDeliveryToS3",
          ] : length([
            for s in jsondecode(aws_kms_key.s3.policy).Statement : s if s.Sid == sid
        ]) == 1
      ])
    )
    error_message = "S3 CMK key policy must add the config.amazonaws.com statement limited by aws:SourceAccount and keep existing statements intact"
  }
}

run "securityhub_account_and_standards" {
  command = apply

  assert {
    condition     = aws_securityhub_account.main.enable_default_standards == false
    error_message = "Security Hub account must disable default standards so only the two explicit subscriptions are enabled"
  }
  assert {
    condition = (
      aws_securityhub_standards_subscription.fsbp_v100.standards_arn == "arn:aws:securityhub:us-east-1::standards/aws-foundational-security-best-practices/v/1.0.0" &&
      aws_securityhub_standards_subscription.cis_v140.standards_arn == "arn:aws:securityhub:us-east-1::standards/cis-aws-foundations-benchmark/v/1.4.0"
    )
    error_message = "Security Hub must subscribe to FSBP v1.0.0 and CIS AWS Foundations Benchmark v1.4.0 by official ARN"
  }
}

# ---- Block 4c: GuardDuty across Regions and EventBridge HIGH+ alerting -----------------------

run "guardduty_detectors_and_features_all_regions" {
  command = apply

  assert {
    condition = (
      length(aws_guardduty_detector.main) == 17 &&
      jsonencode(sort(keys(aws_guardduty_detector.main))) == jsonencode(sort([
        "ap-northeast-1",
        "ap-northeast-2",
        "ap-northeast-3",
        "ap-south-1",
        "ap-southeast-1",
        "ap-southeast-2",
        "ca-central-1",
        "eu-central-1",
        "eu-north-1",
        "eu-west-1",
        "eu-west-2",
        "eu-west-3",
        "sa-east-1",
        "us-east-1",
        "us-east-2",
        "us-west-1",
        "us-west-2",
      ]))
    )
    error_message = "GuardDuty must have one detector in each of the 17 explicit commercial Regions"
  }
  assert {
    condition = alltrue([
      for region in keys(aws_guardduty_detector.main) : (
        aws_guardduty_detector.main[region].region == region &&
        aws_guardduty_detector.main[region].enable == true &&
        aws_guardduty_detector.main[region].finding_publishing_frequency == "FIFTEEN_MINUTES" &&
        try(length(aws_guardduty_detector.main[region].datasources), 0) == 0
      )
    ])
    error_message = "every detector must be enabled with FIFTEEN_MINUTES publishing and no deprecated datasources block"
  }
  assert {
    condition = (
      length(aws_guardduty_detector_feature.s3_protection) == 17 &&
      length(aws_guardduty_detector_feature.malware_protection) == 17 &&
      jsonencode(sort(keys(aws_guardduty_detector_feature.s3_protection))) == jsonencode(sort(keys(aws_guardduty_detector.main))) &&
      jsonencode(sort(keys(aws_guardduty_detector_feature.malware_protection))) == jsonencode(sort(keys(aws_guardduty_detector.main)))
    )
    error_message = "each of the 17 Regions must have both GuardDuty feature resources"
  }
  assert {
    condition = alltrue([
      for region in keys(aws_guardduty_detector_feature.s3_protection) : (
        aws_guardduty_detector_feature.s3_protection[region].region == region &&
        aws_guardduty_detector_feature.s3_protection[region].name == "S3_DATA_EVENTS" &&
        aws_guardduty_detector_feature.s3_protection[region].status == "ENABLED" &&
        aws_guardduty_detector_feature.s3_protection[region].detector_id != null
      )
    ])
    error_message = "S3_DATA_EVENTS must be ENABLED in every one of the 17 Regions"
  }
  assert {
    condition = alltrue([
      for region in keys(aws_guardduty_detector_feature.malware_protection) : (
        aws_guardduty_detector_feature.malware_protection[region].region == region &&
        aws_guardduty_detector_feature.malware_protection[region].name == "EBS_MALWARE_PROTECTION" &&
        aws_guardduty_detector_feature.malware_protection[region].status == "ENABLED" &&
        aws_guardduty_detector_feature.malware_protection[region].detector_id != null
      )
    ])
    error_message = "EBS_MALWARE_PROTECTION must be ENABLED in every one of the 17 Regions"
  }
}

run "guardduty_high_findings_eventbridge_forwarding" {
  command = apply

  assert {
    condition = (
      length(aws_cloudwatch_event_rule.guardduty_forward) == 16 &&
      length(aws_cloudwatch_event_target.guardduty_forward) == 16 &&
      !contains(keys(aws_cloudwatch_event_rule.guardduty_forward), "us-east-1") &&
      length([for region in keys(aws_cloudwatch_event_rule.guardduty_forward) : region if region == "us-east-1"]) == 0
    )
    error_message = "forwarding rules must exist only in the 16 Regions other than us-east-1"
  }
  assert {
    condition = alltrue([
      for region in keys(aws_cloudwatch_event_rule.guardduty_forward) : (
        aws_cloudwatch_event_rule.guardduty_forward[region].region == region &&
        aws_cloudwatch_event_rule.guardduty_forward[region].name == "fleetsec-staging-guardduty-high-forward" &&
        aws_cloudwatch_event_rule.guardduty_forward[region].state == "ENABLED" &&
        jsondecode(aws_cloudwatch_event_rule.guardduty_forward[region].event_pattern).source == ["aws.guardduty"] &&
        jsondecode(aws_cloudwatch_event_rule.guardduty_forward[region].event_pattern)["detail-type"] == ["GuardDuty Finding"] &&
        jsondecode(aws_cloudwatch_event_rule.guardduty_forward[region].event_pattern).detail.severity[0].numeric == [">=", 7]
      )
    ])
    error_message = "each forwarding rule must match aws.guardduty GuardDuty Finding severity >= 7"
  }
  assert {
    condition = alltrue([
      for region in keys(aws_cloudwatch_event_target.guardduty_forward) : (
        aws_cloudwatch_event_target.guardduty_forward[region].region == region &&
        aws_cloudwatch_event_target.guardduty_forward[region].rule == "fleetsec-staging-guardduty-high-forward" &&
        aws_cloudwatch_event_target.guardduty_forward[region].arn == "arn:aws:events:us-east-1:111122223333:event-bus/default" &&
        aws_cloudwatch_event_target.guardduty_forward[region].role_arn == "arn:aws:iam::111122223333:role/fleetsec-staging-guardduty-events-forward"
      )
    ])
    error_message = "each forwarding target must point to the us-east-1 default event bus with the shared role"
  }
}

run "guardduty_central_rule_and_sns_target" {
  command = apply

  assert {
    condition = (
      aws_cloudwatch_event_rule.guardduty_central.region == "us-east-1" &&
      aws_cloudwatch_event_rule.guardduty_central.name == "fleetsec-staging-guardduty-high-alerts" &&
      aws_cloudwatch_event_rule.guardduty_central.state == "ENABLED" &&
      jsondecode(aws_cloudwatch_event_rule.guardduty_central.event_pattern).source == ["aws.guardduty"] &&
      jsondecode(aws_cloudwatch_event_rule.guardduty_central.event_pattern)["detail-type"] == ["GuardDuty Finding"] &&
      jsondecode(aws_cloudwatch_event_rule.guardduty_central.event_pattern).detail.severity[0].numeric == [">=", 7]
    )
    error_message = "the single central rule in us-east-1 must match local and forwarded HIGH+ GuardDuty findings"
  }
  assert {
    condition = (
      aws_cloudwatch_event_target.guardduty_central.region == "us-east-1" &&
      aws_cloudwatch_event_target.guardduty_central.rule == "fleetsec-staging-guardduty-high-alerts" &&
      aws_cloudwatch_event_target.guardduty_central.arn == "arn:aws:sns:us-east-1:111122223333:fleetsec-staging-security-alerts" &&
      try(aws_cloudwatch_event_target.guardduty_central.role_arn, null) == null
    )
    error_message = "the central rule target must publish to the security alerts topic using the topic resource policy"
  }
}

run "guardduty_eventbridge_role_trust_and_policy" {
  command = apply

  assert {
    condition = (
      aws_iam_role.guardduty_forward.name == "fleetsec-staging-guardduty-events-forward" &&
      one([
        for s in jsondecode(aws_iam_role.guardduty_forward.assume_role_policy).Statement : s.Principal.Service
      ]) == "events.amazonaws.com" &&
      one([
        for s in jsondecode(aws_iam_role.guardduty_forward.assume_role_policy).Statement : s.Action
      ]) == "sts:AssumeRole" &&
      one([
        for s in jsondecode(aws_iam_role.guardduty_forward.assume_role_policy).Statement : s.Condition.StringEquals["aws:SourceAccount"]
      ]) == "111122223333"
    )
    error_message = "EventBridge forwarding role trust must allow events.amazonaws.com to assume it with aws:SourceAccount"
  }
  assert {
    condition = (
      jsonencode(sort(one([
        for s in jsondecode(aws_iam_role.guardduty_forward.assume_role_policy).Statement : s.Condition.ArnEquals["aws:SourceArn"]
        ]))) == jsonencode(sort([
        "arn:aws:events:ap-northeast-1:111122223333:rule/fleetsec-staging-guardduty-high-forward",
        "arn:aws:events:ap-northeast-2:111122223333:rule/fleetsec-staging-guardduty-high-forward",
        "arn:aws:events:ap-northeast-3:111122223333:rule/fleetsec-staging-guardduty-high-forward",
        "arn:aws:events:ap-south-1:111122223333:rule/fleetsec-staging-guardduty-high-forward",
        "arn:aws:events:ap-southeast-1:111122223333:rule/fleetsec-staging-guardduty-high-forward",
        "arn:aws:events:ap-southeast-2:111122223333:rule/fleetsec-staging-guardduty-high-forward",
        "arn:aws:events:ca-central-1:111122223333:rule/fleetsec-staging-guardduty-high-forward",
        "arn:aws:events:eu-central-1:111122223333:rule/fleetsec-staging-guardduty-high-forward",
        "arn:aws:events:eu-north-1:111122223333:rule/fleetsec-staging-guardduty-high-forward",
        "arn:aws:events:eu-west-1:111122223333:rule/fleetsec-staging-guardduty-high-forward",
        "arn:aws:events:eu-west-2:111122223333:rule/fleetsec-staging-guardduty-high-forward",
        "arn:aws:events:eu-west-3:111122223333:rule/fleetsec-staging-guardduty-high-forward",
        "arn:aws:events:sa-east-1:111122223333:rule/fleetsec-staging-guardduty-high-forward",
        "arn:aws:events:us-east-2:111122223333:rule/fleetsec-staging-guardduty-high-forward",
        "arn:aws:events:us-west-1:111122223333:rule/fleetsec-staging-guardduty-high-forward",
        "arn:aws:events:us-west-2:111122223333:rule/fleetsec-staging-guardduty-high-forward",
      ])) &&
      alltrue([
        for arn in one([
          for s in jsondecode(aws_iam_role.guardduty_forward.assume_role_policy).Statement : s.Condition.ArnEquals["aws:SourceArn"]
        ]) : !strcontains(arn, "*")
      ])
    )
    error_message = "trust SourceArn must list exactly the 16 exact forwarding rule ARNs without wildcards"
  }
  assert {
    condition = (
      length(jsondecode(aws_iam_role_policy.guardduty_forward.policy).Statement) == 1 &&
      one([
        for s in jsondecode(aws_iam_role_policy.guardduty_forward.policy).Statement : s.Action
      ]) == ["events:PutEvents"] &&
      one([
        for s in jsondecode(aws_iam_role_policy.guardduty_forward.policy).Statement : s.Resource
      ]) == "arn:aws:events:us-east-1:111122223333:event-bus/default"
    )
    error_message = "EventBridge forwarding role policy must allow only events:PutEvents on the exact us-east-1 default bus ARN"
  }
}

run "rejects_invalid_guardduty_region_code" {
  command = plan

  variables {
    guardduty_regions = ["us-east-1", "not-a-region"]
  }

  expect_failures = [var.guardduty_regions]
}

run "accepts_seventeen_guardduty_regions_in_any_order" {
  command = plan

  variables {
    guardduty_regions = [
      "us-west-2",
      "us-west-1",
      "us-east-2",
      "us-east-1",
      "sa-east-1",
      "eu-west-3",
      "eu-west-2",
      "eu-west-1",
      "eu-north-1",
      "eu-central-1",
      "ca-central-1",
      "ap-southeast-2",
      "ap-southeast-1",
      "ap-south-1",
      "ap-northeast-3",
      "ap-northeast-2",
      "ap-northeast-1",
    ]
  }
}

run "rejects_single_guardduty_region" {
  command = plan

  variables {
    guardduty_regions = ["us-east-1"]
  }

  expect_failures = [var.guardduty_regions]
}

run "rejects_sixteen_guardduty_regions" {
  command = plan

  variables {
    guardduty_regions = [
      "ap-northeast-1",
      "ap-northeast-2",
      "ap-northeast-3",
      "ap-south-1",
      "ap-southeast-1",
      "ap-southeast-2",
      "ca-central-1",
      "eu-central-1",
      "eu-north-1",
      "eu-west-1",
      "eu-west-2",
      "eu-west-3",
      "sa-east-1",
      "us-east-1",
      "us-east-2",
      "us-west-1",
    ]
  }

  expect_failures = [var.guardduty_regions]
}

run "rejects_duplicate_guardduty_regions" {
  command = plan

  variables {
    guardduty_regions = [
      "ap-northeast-1",
      "ap-northeast-2",
      "ap-northeast-3",
      "ap-south-1",
      "ap-southeast-1",
      "ap-southeast-2",
      "ca-central-1",
      "eu-central-1",
      "eu-north-1",
      "eu-west-1",
      "eu-west-2",
      "eu-west-3",
      "sa-east-1",
      "us-east-1",
      "us-east-2",
      "us-west-1",
      "us-east-1",
    ]
  }

  expect_failures = [var.guardduty_regions]
}

run "rejects_unauthorized_guardduty_region" {
  command = plan

  variables {
    guardduty_regions = [
      "ap-northeast-1",
      "ap-northeast-2",
      "ap-northeast-3",
      "ap-south-1",
      "ap-southeast-1",
      "ap-southeast-2",
      "ca-central-1",
      "eu-central-1",
      "eu-north-1",
      "eu-west-1",
      "eu-west-2",
      "eu-west-3",
      "sa-east-1",
      "us-east-1",
      "us-east-2",
      "us-west-1",
      "af-south-1",
    ]
  }

  expect_failures = [var.guardduty_regions]
}

run "rejects_guardduty_regions_without_module_region" {
  command = plan

  variables {
    guardduty_regions = ["us-east-2"]
  }

  expect_failures = [var.guardduty_regions]
}

# ---- Final review corrections A1-A5: RDS/FleetPay secrets, forensic bucket, opt-in regions, selectors ----

run "ecs_task_definition_rds_and_fleetpay_secret_references" {
  command = apply

  assert {
    condition = alltrue([
      for c in jsondecode(aws_ecs_task_definition.app.container_definitions) :
      anytrue([for s in c.secrets : s.name == "FLEETPAY_API_KEY" && s.valueFrom == aws_secretsmanager_secret.fleetpay_api_key.arn]) &&
      anytrue([for s in c.secrets : s.name == "FLEETSEC_DB_CREDENTIALS" && s.valueFrom == aws_db_instance.main.master_user_secret[0].secret_arn])
    ])
    error_message = "task definition must reference the FleetPay secret ARN and the exact RDS-managed master secret ARN"
  }
  assert {
    condition = (
      length([
        for s in jsondecode(aws_iam_role_policy.ecs_task.policy).Statement : s
        if s.Sid == "AllowRateLimitTableDataOperations"
      ]) == 1 &&
      !strcontains(aws_iam_role_policy.ecs_task.policy, "secretsmanager") &&
      !strcontains(aws_iam_role_policy.ecs_task.policy, "kms:")
    )
    error_message = "task role must stay unchanged with only DynamoDB rate-limit table actions"
  }
}

run "forensic_bucket_configuration" {
  command = apply

  assert {
    condition = (
      aws_s3_bucket.forensic.bucket == "fleetsec-staging-forensic" &&
      aws_s3_bucket.forensic.object_lock_enabled == true &&
      aws_s3_bucket.forensic.force_destroy == false &&
      output.forensic_bucket_name == "fleetsec-staging-forensic" &&
      output.forensic_bucket_retention_days == 365
    )
    error_message = "forensic bucket must be dedicated with Object Lock enabled and expose the exact required outputs"
  }
  assert {
    condition = (
      one([for c in aws_s3_bucket_versioning.forensic.versioning_configuration : c.status]) == "Enabled" &&
      aws_s3_bucket_public_access_block.forensic.block_public_acls == true &&
      aws_s3_bucket_public_access_block.forensic.block_public_policy == true &&
      aws_s3_bucket_public_access_block.forensic.ignore_public_acls == true &&
      aws_s3_bucket_public_access_block.forensic.restrict_public_buckets == true &&
      one([for r in aws_s3_bucket_ownership_controls.forensic.rule : r.object_ownership]) == "BucketOwnerEnforced"
    )
    error_message = "forensic bucket must enable versioning, all four public access block flags and BucketOwnerEnforced ownership"
  }
  assert {
    condition = (
      one(flatten([for r in aws_s3_bucket_server_side_encryption_configuration.forensic.rule : [for d in r.apply_server_side_encryption_by_default : d.sse_algorithm]])) == "aws:kms" &&
      one(flatten([for r in aws_s3_bucket_server_side_encryption_configuration.forensic.rule : [for d in r.apply_server_side_encryption_by_default : d.kms_master_key_id]])) == aws_kms_key.s3.arn &&
      one([for r in aws_s3_bucket_server_side_encryption_configuration.forensic.rule : r.bucket_key_enabled]) == false
    )
    error_message = "forensic bucket must use SSE-KMS with the S3 CMK"
  }
  assert {
    condition = (
      one(flatten([for r in aws_s3_bucket_object_lock_configuration.forensic.rule : [for d in r.default_retention : d.mode]])) == "COMPLIANCE" &&
      one(flatten([for r in aws_s3_bucket_object_lock_configuration.forensic.rule : [for d in r.default_retention : d.days]])) == 365
    )
    error_message = "forensic bucket Object Lock default retention must be COMPLIANCE from forensic_bucket_retention_days"
  }
  assert {
    condition = alltrue([
      for rule in aws_s3_bucket_lifecycle_configuration.forensic.rule :
      try(length(rule.expiration), 0) == 0 &&
      try(length(rule.noncurrent_version_expiration), 0) == 0 &&
      alltrue([for a in rule.abort_incomplete_multipart_upload : a.days_after_initiation == 7]) &&
      alltrue([for t in rule.transition : t.days == 180 && t.storage_class == "GLACIER"])
    ])
    error_message = "forensic bucket lifecycle must only transition to GLACIER and abort incomplete multipart uploads at 7 days without expiration or noncurrent-version deletion rules"
  }
  assert {
    condition = (
      one([
        for s in jsondecode(aws_s3_bucket_policy.forensic.policy).Statement : s.Condition.Bool["aws:SecureTransport"]
        if s.Sid == "DenyForensicInsecureTransport"
      ]) == "false" &&
      one([
        for s in jsondecode(aws_s3_bucket_policy.forensic.policy).Statement : s.Action
        if s.Sid == "DenyForensicInsecureTransport"
      ]) == "s3:*" &&
      one([
        for s in jsondecode(aws_s3_bucket_policy.forensic.policy).Statement : s.Effect
        if s.Sid == "DenyForensicVersionDeletion"
      ]) == "Deny" &&
      toset(one([
        for s in jsondecode(aws_s3_bucket_policy.forensic.policy).Statement : s.Action
        if s.Sid == "DenyForensicVersionDeletion"
      ])) == toset(["s3:DeleteObject", "s3:DeleteObjectVersion"]) &&
      toset(one([
        for s in jsondecode(aws_s3_bucket_policy.forensic.policy).Statement : s.Resource
        if s.Sid == "DenyForensicVersionDeletion"
      ])) == toset(["arn:aws:s3:::fleetsec-staging-forensic", "arn:aws:s3:::fleetsec-staging-forensic/*"])
    )
    error_message = "forensic bucket policy must deny non-TLS transport and deny version deletion including delete markers"
  }
}

run "forensic_bucket_retention_follows_variable" {
  command = apply

  variables {
    forensic_bucket_retention_days = 730
  }

  assert {
    condition = (
      one(flatten([for r in aws_s3_bucket_object_lock_configuration.forensic.rule : [for d in r.default_retention : d.days]])) == 730 &&
      output.forensic_bucket_retention_days == 730
    )
    error_message = "forensic bucket retention and output must follow forensic_bucket_retention_days"
  }
}

run "guardduty_opt_in_region_included" {
  command = apply

  variables {
    guardduty_opt_in_regions = ["ap-southeast-4"]
  }

  assert {
    condition = (
      length(aws_guardduty_detector.main) == 18 &&
      contains(keys(aws_guardduty_detector.main), "ap-southeast-4") &&
      aws_guardduty_detector.main["ap-southeast-4"].region == "ap-southeast-4" &&
      aws_guardduty_detector.main["ap-southeast-4"].enable == true
    )
    error_message = "an accepted commercial opt-in region must get an enabled GuardDuty detector in addition to the 17 mandatory regions"
  }
  assert {
    condition = (
      length(aws_guardduty_detector_feature.s3_protection) == 18 &&
      length(aws_guardduty_detector_feature.malware_protection) == 18 &&
      contains(keys(aws_guardduty_detector_feature.s3_protection), "ap-southeast-4") &&
      aws_guardduty_detector_feature.s3_protection["ap-southeast-4"].status == "ENABLED" &&
      aws_guardduty_detector_feature.malware_protection["ap-southeast-4"].status == "ENABLED"
    )
    error_message = "an accepted opt-in region must get both GuardDuty features enabled"
  }
  assert {
    condition = (
      length(aws_cloudwatch_event_rule.guardduty_forward) == 17 &&
      contains(keys(aws_cloudwatch_event_rule.guardduty_forward), "ap-southeast-4") &&
      contains(keys(aws_cloudwatch_event_rule.guardduty_forward), "us-east-1") == false &&
      contains(one([
        for s in jsondecode(aws_iam_role.guardduty_forward.assume_role_policy).Statement : s.Condition.ArnEquals["aws:SourceArn"]
      ]), "arn:aws:events:ap-southeast-4:111122223333:rule/fleetsec-staging-guardduty-high-forward")
    )
    error_message = "an accepted opt-in region must be included in EventBridge forwarding rules and trust policy exact ARNs"
  }
}

run "rejects_zero_forensic_bucket_retention" {
  command = plan

  variables {
    forensic_bucket_retention_days = 0
  }

  expect_failures = [var.forensic_bucket_retention_days]
}

run "rejects_fractional_forensic_bucket_retention" {
  command = plan

  variables {
    forensic_bucket_retention_days = 1.5
  }

  expect_failures = [var.forensic_bucket_retention_days]
}

run "rejects_over_max_forensic_bucket_retention" {
  command = plan

  variables {
    forensic_bucket_retention_days = 36501
  }

  expect_failures = [var.forensic_bucket_retention_days]
}

run "rejects_duplicate_guardduty_opt_in_regions" {
  command = plan

  variables {
    guardduty_opt_in_regions = ["af-south-1", "af-south-1"]
  }

  expect_failures = [var.guardduty_opt_in_regions]
}

run "rejects_invalid_guardduty_opt_in_region" {
  command = plan

  variables {
    guardduty_opt_in_regions = ["not-a-region"]
  }

  expect_failures = [var.guardduty_opt_in_regions]
}

run "rejects_cn_partition_guardduty_opt_in_region" {
  command = plan

  variables {
    guardduty_opt_in_regions = ["cn-north-1"]
  }

  expect_failures = [var.guardduty_opt_in_regions]
}

run "rejects_us_gov_partition_guardduty_opt_in_region" {
  command = plan

  variables {
    guardduty_opt_in_regions = ["us-gov-west-1"]
  }

  expect_failures = [var.guardduty_opt_in_regions]
}

run "rejects_guardduty_opt_in_overlap_with_defaults" {
  command = plan

  variables {
    guardduty_opt_in_regions = ["us-east-1"]
  }

  expect_failures = [var.guardduty_opt_in_regions]
}
