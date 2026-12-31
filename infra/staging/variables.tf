variable "aws_region" {
  description = "Root region. Fixed and explicit: us-east-1."
  type        = string
  default     = "us-east-1"

  validation {
    condition     = var.aws_region == "us-east-1"
    error_message = "The staging root region is fixed to us-east-1."
  }
}

variable "account_id" {
  description = "12-digit account ID used to build deterministic ARNs in policy documents. Default is a fictitious placeholder for the offline plan; the real account ID must be supplied for apply."
  type        = string
  default     = "111122223333"

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be exactly 12 digits."
  }
}

variable "name_prefix" {
  description = "Deterministic name prefix for the staging baseline."
  type        = string
  default     = "fleetsec-staging"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,20}$", var.name_prefix))
    error_message = "name_prefix must be lowercase alphanumeric with hyphens, 3-21 characters, starting with a letter."
  }
}

variable "az_ids" {
  description = "Availability Zone IDs (use1-az*) for the public, app and data subnets. At least two; use1-az3 is rejected."
  type        = list(string)
  default     = ["use1-az1", "use1-az4"]

  validation {
    condition     = length(var.az_ids) >= 2
    error_message = "az_ids must contain at least two Availability Zone IDs."
  }

  validation {
    condition     = length(distinct(var.az_ids)) == length(var.az_ids)
    error_message = "az_ids must not contain duplicates."
  }

  validation {
    condition     = alltrue([for az in var.az_ids : can(regex("^use1-az[0-9]+$", az))])
    error_message = "az_ids must be us-east-1 Availability Zone IDs (use1-az<N>)."
  }

  validation {
    condition     = !contains(var.az_ids, "use1-az3")
    error_message = "az_ids must not contain use1-az3 (excluded by the architecture decision)."
  }
}

variable "object_lock_retention_days" {
  description = "Default Object Lock retention in days (COMPLIANCE) for the logs bucket."
  type        = number
  default     = 365

  validation {
    condition     = var.object_lock_retention_days >= 1 && var.object_lock_retention_days <= 36500 && floor(var.object_lock_retention_days) == var.object_lock_retention_days
    error_message = "object_lock_retention_days must be a whole number between 1 and 36500."
  }
}

# Operational configuration default for the dedicated forensic evidence bucket, not a legal
# retention period. AWS documents a maximum Object Lock retention of 100 years (36500 days):
# https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-managing.html#object-lock-managing-retention-limits
variable "forensic_bucket_retention_days" {
  description = "Default Object Lock retention in whole days (COMPLIANCE mode) for the dedicated forensic evidence bucket. Operational configuration default, not a legal retention period; AWS maximum is 36500 days (100 years)."
  type        = number
  default     = 365

  validation {
    condition     = var.forensic_bucket_retention_days >= 1 && var.forensic_bucket_retention_days <= 36500 && floor(var.forensic_bucket_retention_days) == var.forensic_bucket_retention_days
    error_message = "forensic_bucket_retention_days must be a whole number between 1 and 36500 (AWS Object Lock maximum is 36500 days)."
  }
}

variable "flow_log_retention_days" {
  description = "CloudWatch Logs retention for the VPC Flow Logs log group."
  type        = number
  default     = 365

  validation {
    condition = contains(
      [1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365, 400, 545, 731, 1096, 1827, 2192, 2557, 2922, 3288, 3653],
      var.flow_log_retention_days
    )
    error_message = "flow_log_retention_days must be one of the retention values supported by Amazon CloudWatch Logs."
  }
}

variable "hosted_zone_id" {
  description = "Route 53 public hosted zone ID that receives the ACM DNS validation CNAME records (no data source lookup). No default: the real zone ID must be supplied for apply; the offline CI plan passes a documented placeholder."
  type        = string

  validation {
    condition     = can(regex("^Z[0-9A-Z]{12,32}$", var.hosted_zone_id))
    error_message = "hosted_zone_id must be a Route 53 public hosted zone ID (Z followed by 12-32 uppercase alphanumeric characters)."
  }
}

variable "viewer_domain_name" {
  description = "Viewer (CloudFront) certificate domain name in the public hosted zone. Lowercase DNS name without wildcards. No default: the real name must be supplied for apply; the offline CI plan passes a documented placeholder."
  type        = string

  validation {
    condition     = can(regex("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}$", var.viewer_domain_name)) && !strcontains(var.viewer_domain_name, "*")
    error_message = "viewer_domain_name must be a lowercase DNS name without wildcards."
  }
}

variable "origin_domain_name" {
  description = "Origin (internal ALB) certificate domain name in the public hosted zone. Lowercase DNS name without wildcards. No default: the real name must be supplied for apply; the offline CI plan passes a documented placeholder."
  type        = string

  validation {
    condition     = can(regex("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}$", var.origin_domain_name)) && !strcontains(var.origin_domain_name, "*")
    error_message = "origin_domain_name must be a lowercase DNS name without wildcards."
  }
}

variable "cloudfront_prefix_list_id" {
  description = "AWS managed CloudFront origin-facing prefix list ID allowed as TCP/443 ingress only on the ALB security group. Mandatory: no default; the offline CI plan passes a documented placeholder."
  type        = string

  validation {
    condition     = can(regex("^pl-[0-9a-f]{8,32}$", var.cloudfront_prefix_list_id))
    error_message = "cloudfront_prefix_list_id must be an AWS prefix list ID (pl- followed by 8-32 lowercase hex digits)."
  }
}

variable "image_tag" {
  description = "Immutable ECR image tag referenced by the ECS task definition. Must not be latest."
  type        = string
  default     = "1.0.0"

  validation {
    condition     = can(regex("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$", var.image_tag)) && var.image_tag != "latest"
    error_message = "image_tag must be a non-empty immutable tag (letters, digits, '.', '_' or '-') and must not be latest."
  }
}

variable "security_alert_email" {
  description = "Email endpoint for the security alerts SNS topic subscription. Staging default is a fictitious example.com address; email subscription confirmation is N/A operativo without a real account."
  type        = string
  default     = "security-alerts@example.com"

  validation {
    condition     = can(regex("^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$", var.security_alert_email)) && !strcontains(var.security_alert_email, "..")
    error_message = "security_alert_email must be a valid email address (local-part@domain.tld) without consecutive dots."
  }
}

variable "guardduty_regions" {
  description = "Explicit list of the 17 commercial AWS Regions enabled by default for GuardDuty, S3 Protection and Malware Protection for EC2. Opt-in Regions are configured separately in guardduty_opt_in_regions; no data sources."
  type        = list(string)
  default = [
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

  validation {
    condition = length(var.guardduty_regions) == 17 && toset(var.guardduty_regions) == toset([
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
    ])
    error_message = "guardduty_regions must contain exactly the 17 commercial Regions enabled by default as a set: 17 elements, no duplicates, no foreign Regions and no missing Regions (order does not matter)."
  }
}

# Opt-in Regions must be enabled in the AWS account before deployment; the actual account
# state is not queried (no AWS data sources). Official opt-in commercial Region list consulted
# on 2026-12-31: https://docs.aws.amazon.com/accounts/latest/reference/manage-acct-regions.html
variable "guardduty_opt_in_regions" {
  description = "Explicit list of commercial AWS opt-in Regions where GuardDuty, S3 Protection, Malware Protection for EC2 and EventBridge forwarding are also enabled. Each Region must be enabled in the account before deployment; the actual account state is not queried. Empty by default; non-commercial partitions are rejected."
  type        = list(string)
  default     = []

  validation {
    condition     = length(distinct(var.guardduty_opt_in_regions)) == length(var.guardduty_opt_in_regions)
    error_message = "guardduty_opt_in_regions must not contain duplicates."
  }

  validation {
    condition = alltrue([
      for region in var.guardduty_opt_in_regions : contains([
        "af-south-1",
        "ap-east-1",
        "ap-east-2",
        "ap-south-2",
        "ap-southeast-3",
        "ap-southeast-4",
        "ap-southeast-5",
        "ap-southeast-6",
        "ap-southeast-7",
        "ca-west-1",
        "eu-central-2",
        "eu-south-1",
        "eu-south-2",
        "il-central-1",
        "me-central-1",
        "me-south-1",
        "mx-central-1",
      ], region)
    ])
    error_message = "guardduty_opt_in_regions must contain only official AWS commercial opt-in Regions: af-south-1, ap-east-1, ap-east-2, ap-south-2, ap-southeast-3, ap-southeast-4, ap-southeast-5, ap-southeast-6, ap-southeast-7, ca-west-1, eu-central-2, eu-south-1, eu-south-2, il-central-1, me-central-1, me-south-1, mx-central-1."
  }

  validation {
    condition     = alltrue([for region in var.guardduty_opt_in_regions : !startswith(region, "cn-") && !startswith(region, "us-gov-")])
    error_message = "guardduty_opt_in_regions must not contain non-commercial partition Regions (cn-* or us-gov-*)."
  }

  validation {
    condition = !anytrue([
      for region in var.guardduty_opt_in_regions : contains([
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
      ], region)
    ])
    error_message = "guardduty_opt_in_regions must not overlap the 17 default commercial Regions validated in guardduty_regions."
  }
}
