variable "aws_region" {
  description = "AWS region for the block 4a baseline. Fixed to us-east-1 (AZ IDs and the CloudTrail/WAF home region assumptions depend on it)."
  type        = string
  default     = "us-east-1"

  validation {
    condition     = var.aws_region == "us-east-1"
    error_message = "aws_region must be us-east-1 in block 4a (AZ ID validation and global service home region are tied to us-east-1)."
  }
}

variable "account_id" {
  description = "12-digit AWS account ID used to build deterministic ARNs in policy documents. A fictitious value is valid for offline plans; the real account ID is required for apply."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be exactly 12 digits."
  }
}

variable "name_prefix" {
  description = "Deterministic name prefix for every resource and ARN built by this module."
  type        = string
  default     = "fleetsec-staging"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,20}$", var.name_prefix))
    error_message = "name_prefix must be lowercase alphanumeric with hyphens, 3-21 characters, starting with a letter."
  }
}

variable "az_ids" {
  description = "Availability Zone IDs (use1-az*) used for the public, app and data subnets. At least two zones; use1-az3 is rejected."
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

variable "vpc_cidr" {
  description = "CIDR block for the staging VPC."
  type        = string
  default     = "10.20.0.0/16"

  validation {
    condition     = can(cidrhost(var.vpc_cidr, 0)) && endswith(var.vpc_cidr, "/16")
    error_message = "vpc_cidr must be a valid /16 CIDR block."
  }
}

variable "object_lock_retention_days" {
  description = "Default Object Lock retention in days (COMPLIANCE mode) for the logs bucket."
  type        = number
  default     = 365

  validation {
    condition     = var.object_lock_retention_days >= 1 && var.object_lock_retention_days <= 36500 && floor(var.object_lock_retention_days) == var.object_lock_retention_days
    error_message = "object_lock_retention_days must be a whole number between 1 and 36500."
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

variable "tags" {
  description = "Additional tags applied to every taggable resource."
  type        = map(string)
  default     = {}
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
