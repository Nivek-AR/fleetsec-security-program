module "security_baseline" {
  source = "../../modules/security-baseline"

  aws_region                     = var.aws_region
  account_id                     = var.account_id
  name_prefix                    = var.name_prefix
  az_ids                         = var.az_ids
  object_lock_retention_days     = var.object_lock_retention_days
  forensic_bucket_retention_days = var.forensic_bucket_retention_days
  flow_log_retention_days        = var.flow_log_retention_days
  image_tag                      = var.image_tag
  hosted_zone_id                 = var.hosted_zone_id
  viewer_domain_name             = var.viewer_domain_name
  origin_domain_name             = var.origin_domain_name
  cloudfront_prefix_list_id      = var.cloudfront_prefix_list_id
  security_alert_email           = var.security_alert_email
  guardduty_regions              = var.guardduty_regions
  guardduty_opt_in_regions       = var.guardduty_opt_in_regions
}
