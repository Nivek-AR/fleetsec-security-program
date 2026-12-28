resource "aws_cloudwatch_log_group" "flow_logs" {
  name              = local.flow_log_group_name
  retention_in_days = var.flow_log_retention_days
  kms_key_id        = aws_kms_key.logs.arn
  tags              = merge(local.common_tags, { Name = local.flow_log_group_name })
}

resource "aws_flow_log" "cloudwatch" {
  vpc_id               = aws_vpc.main.id
  traffic_type         = "ALL"
  log_destination_type = "cloud-watch-logs"
  log_destination      = local.flow_log_group_arn
  iam_role_arn         = local.flow_logs_role_arn
  tags                 = merge(local.common_tags, { Name = "${var.name_prefix}-flow-logs-cwl" })

  depends_on = [aws_iam_role_policy.flow_logs]
}

resource "aws_flow_log" "s3" {
  vpc_id               = aws_vpc.main.id
  traffic_type         = "ALL"
  log_destination_type = "s3"
  log_destination      = local.logs_bucket_arn
  tags                 = merge(local.common_tags, { Name = "${var.name_prefix}-flow-logs-s3" })

  depends_on = [aws_s3_bucket_policy.logs]
}
