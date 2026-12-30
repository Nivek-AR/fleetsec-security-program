# Block 4c: AWS Config in us-east-1 only.
# The configuration recorder uses the AWS Config service-linked role and records all
# supported resource types, including global resources. The delivery channel writes to a
# dedicated prefix of the logs bucket encrypted with the S3 CMK. AWS Config uses the
# config.amazonaws.com service principal for S3 and KMS delivery because the service-linked
# role does not have S3 or KMS permissions (official Config delivery-channel documentation).

locals {
  config_recorder_name         = "${var.name_prefix}-config"
  config_delivery_channel_name = "${var.name_prefix}-config"
  config_s3_key_prefix         = "config"
  config_slr_arn               = "arn:aws:iam::${var.account_id}:role/aws-service-role/config.amazonaws.com/AWSServiceRoleForConfig"
}

resource "aws_iam_service_linked_role" "config" {
  aws_service_name = "config.amazonaws.com"
  description      = "${var.name_prefix} AWS Config service-linked role"
  tags             = merge(local.block4c_tags, { Name = "AWSServiceRoleForConfig" })
}

resource "aws_config_configuration_recorder" "main" {
  name     = local.config_recorder_name
  role_arn = local.config_slr_arn

  recording_group {
    all_supported                 = true
    include_global_resource_types = true
  }

  depends_on = [aws_iam_service_linked_role.config]
}

resource "aws_config_delivery_channel" "main" {
  name           = local.config_delivery_channel_name
  s3_bucket_name = local.logs_bucket_name
  s3_key_prefix  = local.config_s3_key_prefix
  s3_kms_key_arn = aws_kms_key.s3.arn

  depends_on = [
    aws_s3_bucket_policy.logs,
    aws_kms_key.s3,
    aws_config_configuration_recorder.main,
  ]
}

resource "aws_config_configuration_recorder_status" "main" {
  name       = aws_config_configuration_recorder.main.name
  is_enabled = true

  depends_on = [aws_config_delivery_channel.main]
}

# AWS Config managed rules required by the block 4c ficha. All run in us-east-1.
resource "aws_config_config_rule" "cloudtrail_enabled" {
  name        = "${var.name_prefix}-cloudtrail-enabled"
  description = "Checks that the CloudTrail trail is enabled (AWS Config managed rule CLOUD_TRAIL_ENABLED)."

  source {
    owner             = "AWS"
    source_identifier = "CLOUD_TRAIL_ENABLED"
  }

  tags = merge(local.block4c_tags, { Name = "${var.name_prefix}-cloudtrail-enabled" })
}

resource "aws_config_config_rule" "encrypted_volumes" {
  name        = "${var.name_prefix}-encrypted-volumes"
  description = "Checks that attached EBS volumes are encrypted (AWS Config managed rule ENCRYPTED_VOLUMES)."

  source {
    owner             = "AWS"
    source_identifier = "ENCRYPTED_VOLUMES"
  }

  tags = merge(local.block4c_tags, { Name = "${var.name_prefix}-encrypted-volumes" })
}

resource "aws_config_config_rule" "guardduty_enabled_centralized" {
  name        = "${var.name_prefix}-guardduty-enabled-centralized"
  description = "Checks that GuardDuty is enabled in us-east-1 (AWS Config managed rule GUARDDUTY_ENABLED_CENTRALIZED)."

  source {
    owner             = "AWS"
    source_identifier = "GUARDDUTY_ENABLED_CENTRALIZED"
  }

  tags = merge(local.block4c_tags, { Name = "${var.name_prefix}-guardduty-enabled-centralized" })
}

resource "aws_config_config_rule" "s3_bucket_public_read_prohibited" {
  name        = "${var.name_prefix}-s3-bucket-public-read-prohibited"
  description = "Checks that S3 buckets do not allow public read access (AWS Config managed rule S3_BUCKET_PUBLIC_READ_PROHIBITED)."

  source {
    owner             = "AWS"
    source_identifier = "S3_BUCKET_PUBLIC_READ_PROHIBITED"
  }

  tags = merge(local.block4c_tags, { Name = "${var.name_prefix}-s3-bucket-public-read-prohibited" })
}

resource "aws_config_config_rule" "iam_password_policy" {
  name        = "${var.name_prefix}-iam-password-policy"
  description = "Checks the IAM account password policy against the module policy (AWS Config managed rule IAM_PASSWORD_POLICY)."

  source {
    owner             = "AWS"
    source_identifier = "IAM_PASSWORD_POLICY"
  }

  input_parameters = jsonencode({
    MaxPasswordAge             = 90
    MinimumPasswordLength      = 14
    PasswordReusePrevention    = 24
    RequireLowercaseCharacters = true
    RequireNumbers             = true
    RequireSymbols             = true
    RequireUppercaseCharacters = true
  })

  tags = merge(local.block4c_tags, { Name = "${var.name_prefix}-iam-password-policy" })
}

resource "aws_config_config_rule" "root_account_mfa_enabled" {
  name        = "${var.name_prefix}-root-account-mfa-enabled"
  description = "Checks that the root account requires MFA for console sign-in (AWS Config managed rule ROOT_ACCOUNT_MFA_ENABLED)."

  source {
    owner             = "AWS"
    source_identifier = "ROOT_ACCOUNT_MFA_ENABLED"
  }

  tags = merge(local.block4c_tags, { Name = "${var.name_prefix}-root-account-mfa-enabled" })
}

resource "aws_config_config_rule" "iam_root_access_key_check" {
  name        = "${var.name_prefix}-iam-root-access-key-check"
  description = "Checks that no root user access key exists (AWS Config managed rule IAM_ROOT_ACCESS_KEY_CHECK)."

  source {
    owner             = "AWS"
    source_identifier = "IAM_ROOT_ACCESS_KEY_CHECK"
  }

  tags = merge(local.block4c_tags, { Name = "${var.name_prefix}-iam-root-access-key-check" })
}
