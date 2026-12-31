output "vpc_id" {
  description = "Staging VPC ID."
  value       = aws_vpc.main.id
}

output "public_subnet_ids" {
  description = "Public subnet IDs."
  value       = aws_subnet.public[*].id
}

output "app_subnet_ids" {
  description = "Application subnet IDs."
  value       = aws_subnet.app[*].id
}

output "data_subnet_ids" {
  description = "Data subnet IDs."
  value       = aws_subnet.data[*].id
}

output "default_security_group_id" {
  description = "VPC default security group ID."
  value       = aws_default_security_group.default.id
}

output "data_network_acl_id" {
  description = "Data tier network ACL ID."
  value       = aws_network_acl.data.id
}

output "logs_bucket_name" {
  description = "Logs bucket name (Object Lock COMPLIANCE)."
  value       = aws_s3_bucket.logs.bucket
}

output "logs_bucket_arn" {
  description = "Logs bucket ARN."
  value       = local.logs_bucket_arn
}

output "forensic_bucket_name" {
  description = "Dedicated forensic evidence bucket name (Object Lock COMPLIANCE)."
  value       = aws_s3_bucket.forensic.bucket
}

output "forensic_bucket_retention_days" {
  description = "Configured default Object Lock retention in days (COMPLIANCE) for the forensic bucket. Operational default, not a legal retention period."
  value       = var.forensic_bucket_retention_days
}

output "cloudtrail_arn" {
  description = "CloudTrail trail ARN."
  value       = local.trail_arn
}

output "s3_kms_key_arn" {
  description = "CMK protecting the logs bucket, CloudTrail and Flow Logs delivery."
  value       = aws_kms_key.s3.arn
}

output "logs_kms_key_arn" {
  description = "CMK protecting the CloudWatch Logs Flow Logs group."
  value       = aws_kms_key.logs.arn
}

output "flow_log_cloudwatch_id" {
  description = "Flow Log ID with CloudWatch Logs destination."
  value       = aws_flow_log.cloudwatch.id
}

output "flow_log_s3_id" {
  description = "Flow Log ID with S3 destination."
  value       = aws_flow_log.s3.id
}

output "flow_log_group_name" {
  description = "CloudWatch Logs log group name for Flow Logs."
  value       = local.flow_log_group_name
}

output "flow_logs_role_arn" {
  description = "IAM role ARN used by Flow Logs to publish to CloudWatch Logs."
  value       = local.flow_logs_role_arn
}
