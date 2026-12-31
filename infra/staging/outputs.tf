output "vpc_id" {
  description = "Staging VPC ID."
  value       = module.security_baseline.vpc_id
}

output "public_subnet_ids" {
  description = "Public subnet IDs."
  value       = module.security_baseline.public_subnet_ids
}

output "app_subnet_ids" {
  description = "Application subnet IDs."
  value       = module.security_baseline.app_subnet_ids
}

output "data_subnet_ids" {
  description = "Data subnet IDs."
  value       = module.security_baseline.data_subnet_ids
}

output "default_security_group_id" {
  description = "VPC default security group ID."
  value       = module.security_baseline.default_security_group_id
}

output "data_network_acl_id" {
  description = "Data tier network ACL ID."
  value       = module.security_baseline.data_network_acl_id
}

output "logs_bucket_name" {
  description = "Logs bucket name."
  value       = module.security_baseline.logs_bucket_name
}

output "logs_bucket_arn" {
  description = "Logs bucket ARN."
  value       = module.security_baseline.logs_bucket_arn
}

output "forensic_bucket_name" {
  description = "Dedicated forensic evidence bucket name (Object Lock COMPLIANCE)."
  value       = module.security_baseline.forensic_bucket_name
}

output "forensic_bucket_retention_days" {
  description = "Configured default Object Lock retention in days (COMPLIANCE) for the forensic bucket. Operational default, not a legal retention period."
  value       = module.security_baseline.forensic_bucket_retention_days
}

output "cloudtrail_arn" {
  description = "CloudTrail trail ARN."
  value       = module.security_baseline.cloudtrail_arn
}

output "s3_kms_key_arn" {
  description = "CMK for the logs bucket, CloudTrail and Flow Logs delivery."
  value       = module.security_baseline.s3_kms_key_arn
}

output "logs_kms_key_arn" {
  description = "CMK for the CloudWatch Logs Flow Logs group."
  value       = module.security_baseline.logs_kms_key_arn
}

output "flow_log_cloudwatch_id" {
  description = "Flow Log ID with CloudWatch Logs destination."
  value       = module.security_baseline.flow_log_cloudwatch_id
}

output "flow_log_s3_id" {
  description = "Flow Log ID with S3 destination."
  value       = module.security_baseline.flow_log_s3_id
}

output "flow_log_group_name" {
  description = "CloudWatch Logs group name for Flow Logs."
  value       = module.security_baseline.flow_log_group_name
}

output "flow_logs_role_arn" {
  description = "IAM role ARN for Flow Logs to CloudWatch Logs."
  value       = module.security_baseline.flow_logs_role_arn
}
