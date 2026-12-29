# Application secrets created without a version: no secret value exists in Terraform,
# the plan, the state or Git. Without a version they are not usable; before a first
# real boot the values are loaded out of band with a controlled procedure (see
# docs/secrets-policy.md) and never enter the repository.
#
# No automatic rotation: documented risk acceptance. Rotating AUTH_ACCOUNT_HMAC_KEY
# changes account hashes; rotating JWT_SIGNING_KEY invalidates active sessions. Automatic
# rotation requires key-version support in the application (backlog). Manual rotation
# procedure is documented in docs/secrets-policy.md.

resource "aws_secretsmanager_secret" "jwt_signing_key" {
  #checkov:skip=CKV2_AWS_57: Risk acceptance, not a false positive. The app secrets are created without values and automatic rotation needs application support for key versions; rotation is manual and tracked in the block 4 backlog. Owner: Kevin Avilez. Date: 2026-12-28. Reference: docs/secrets-policy.md section 4 and docs/terraform-baseline.md skips table.
  name        = local.jwt_secret_name
  description = "JWT signing key (JWT_SIGNING_KEY) for FleetSec API. Value loaded out of band; no version in Terraform."
  kms_key_id  = aws_kms_key.secrets.arn
  tags        = merge(local.block4b_tags, { Name = local.jwt_secret_name })
}

resource "aws_secretsmanager_secret" "auth_account_hmac_key" {
  #checkov:skip=CKV2_AWS_57: Risk acceptance, not a false positive. The app secrets are created without values and automatic rotation needs application support for key versions; rotation is manual and tracked in the block 4 backlog. Owner: Kevin Avilez. Date: 2026-12-28. Reference: docs/secrets-policy.md section 4 and docs/terraform-baseline.md skips table.
  name        = local.hmac_secret_name
  description = "Account HMAC key (AUTH_ACCOUNT_HMAC_KEY) for FleetSec API. Value loaded out of band; no version in Terraform."
  kms_key_id  = aws_kms_key.secrets.arn
  tags        = merge(local.block4b_tags, { Name = local.hmac_secret_name })
}
