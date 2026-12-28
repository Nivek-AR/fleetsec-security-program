module "security_baseline" {
  source = "../../modules/security-baseline"

  aws_region                          = var.aws_region
  account_id                          = var.account_id
  name_prefix                         = var.name_prefix
  az_ids                              = var.az_ids
  object_lock_retention_days          = var.object_lock_retention_days
  flow_log_retention_days             = var.flow_log_retention_days
  negative_default_sg_ingress_enabled = true
}
