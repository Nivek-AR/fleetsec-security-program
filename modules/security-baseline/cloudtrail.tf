resource "aws_cloudtrail" "main" {
  #checkov:skip=CKV_AWS_252:CloudTrail SNS topic is part of block 4c alarms, not block 4a.
  #checkov:skip=CKV2_AWS_10:CloudTrail to CloudWatch Logs integration and metric filters are block 4c scope.
  name                          = local.trail_name
  s3_bucket_name                = local.logs_bucket_name
  is_multi_region_trail         = true
  enable_log_file_validation    = true
  include_global_service_events = true
  kms_key_id                    = aws_kms_key.s3.arn
  tags                          = merge(local.common_tags, { Name = local.trail_name })

  depends_on = [
    aws_s3_bucket_policy.logs,
    aws_kms_key.s3,
  ]
}
