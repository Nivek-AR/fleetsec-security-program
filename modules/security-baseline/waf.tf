# Edge WAF (block 4b-2b): one CLOUDFRONT-scope web ACL protecting the distribution and one
# REGIONAL-scope web ACL protecting the internal ALB, both in us-east-1 (the module region).
#
#   * Both web ACLs declare every rule inline inside aws_wafv2_web_acl (no aws_wafv2_web_acl_rule):
#     the known provider limitation for inline rules is accepted and every priority is explicit
#     and asserted by terraform test.
#   * CloudFront web ACL rules, in priority order: 1 geo (block outside CO/PE/US unless the client
#     IP is in the temporary exceptions IP set), 2 login rate limit (1000 requests / 300 s per IP,
#     scope-down to POST /api/v1/auth/login), 3 AWSManagedRulesSQLiRuleSet Version_2.7,
#     4 AWSManagedRulesKnownBadInputsRuleSet Version_1.30 and 5 AWSManagedRulesCommonRuleSet
#     Version_1.24. Every Count rule of SQLi 2.7 and KnownBadInputs 1.30 is overridden to BLOCK
#     one by one (never with a global override).
#   * The regional (ALB) web ACL has only the three managed rule groups with the same overrides:
#     no geo and no rate limit because this WAF sees the CloudFront IP, not the user IP, and the
#     ALB only receives traffic from CloudFront through its security group.
#   * Data protection masks the WAF outputs (logs and sampled requests) for the authorization and
#     cookie headers and the plate, file, url and next query arguments. Values still reach the
#     origin; this is not a sanitization of any other log.
#   * WAF logs are security telemetry and do not replace ALB or CloudFront access logs (Next
#     Steps): they only cover requests that WAF inspects.

locals {
  waf_cloudfront_acl_name       = "${var.name_prefix}-cloudfront"
  waf_alb_acl_name              = "${var.name_prefix}-alb"
  waf_cloudfront_log_group_name = "aws-waf-logs-${var.name_prefix}-cloudfront"
  waf_alb_log_group_name        = "aws-waf-logs-${var.name_prefix}-alb"
  waf_cloudfront_log_group_arn  = "arn:aws:logs:${var.aws_region}:${var.account_id}:log-group:${local.waf_cloudfront_log_group_name}"
  waf_alb_log_group_arn         = "arn:aws:logs:${var.aws_region}:${var.account_id}:log-group:${local.waf_alb_log_group_name}"
  # Official AWS form for the CloudWatch Logs resource policy that allows delivery.logs.amazonaws.com
  # (CloudWatch Logs User Guide, log group resource policy): the source ARN scope of the account and
  # region is used in the ArnLike condition, restricted by the SourceAccount condition and by the
  # Resource list of the log groups below.
  waf_delivery_source_arn_scope = "arn:aws:logs:${var.aws_region}:${var.account_id}:*"
}

# Temporary geographic exceptions: IPv4 CIDR blocks with an RFC 3339 expiry, reason and owner.
# The geo rule blocks a request outside CO/PE/US only when its IP is not in this IP set. The IP set
# is CLOUDFRONT scope and IPv4 only, matching is_ipv6_enabled = false on the distribution.
resource "aws_wafv2_ip_set" "geo_exceptions" {
  name               = "${var.name_prefix}-geo-exceptions"
  description        = "${var.name_prefix} temporary geographic exceptions (IPv4, expiring)"
  scope              = "CLOUDFRONT"
  ip_address_version = "IPV4"
  addresses          = [for item in var.geo_exceptions : item.cidr]
  tags               = merge(local.block4b_tags, { Name = "${var.name_prefix}-geo-exceptions" })
}

resource "aws_wafv2_web_acl" "cloudfront" {
  name        = local.waf_cloudfront_acl_name
  description = "${var.name_prefix} CloudFront edge web ACL (geo, login rate limit, AWS managed rules)"
  scope       = "CLOUDFRONT"

  default_action {
    allow {}
  }

  # Priority 1: geo. Blocks when the request is not from CO, PE or US and its IP is not in the
  # temporary exceptions IP set.
  rule {
    name     = "geo-block"
    priority = 1

    action {
      block {}
    }

    statement {
      and_statement {
        statement {
          not_statement {
            statement {
              geo_match_statement {
                country_codes = ["CO", "PE", "US"]
              }
            }
          }
        }
        statement {
          not_statement {
            statement {
              ip_set_reference_statement {
                arn = aws_wafv2_ip_set.geo_exceptions.arn
              }
            }
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "fleetsecGeoBlock"
      sampled_requests_enabled   = true
    }
  }

  # Priority 2: 1000 requests per 300 s aggregated by IP, scope-down to POST on the exact login
  # URI. The WAF rate is complementary to the application's per-IP and per-account layers.
  rule {
    name     = "login-rate-limit"
    priority = 2

    action {
      block {}
    }

    statement {
      rate_based_statement {
        limit                 = 1000
        evaluation_window_sec = 300
        aggregate_key_type    = "IP"

        scope_down_statement {
          and_statement {
            statement {
              byte_match_statement {
                search_string         = "POST"
                positional_constraint = "EXACTLY"
                field_to_match {
                  method {}
                }
                text_transformation {
                  priority = 0
                  type     = "NONE"
                }
              }
            }
            statement {
              byte_match_statement {
                search_string         = "/api/v1/auth/login"
                positional_constraint = "EXACTLY"
                field_to_match {
                  uri_path {}
                }
                text_transformation {
                  priority = 0
                  type     = "NONE"
                }
              }
            }
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "fleetsecLoginRateLimit"
      sampled_requests_enabled   = true
    }
  }

  # Priority 3: AWSManagedRulesSQLiRuleSet Version_2.7. The four SQLiMultibyteEscapeBypass_* rules
  # are released as Count and are overridden to BLOCK one by one.
  rule {
    name     = "managed-sqli"
    priority = 3

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesSQLiRuleSet"
        vendor_name = "AWS"
        version     = "Version_2.7"

        rule_action_override {
          name = "SQLiMultibyteEscapeBypass_URIPATH"
          action_to_use {
            block {}
          }
        }
        rule_action_override {
          name = "SQLiMultibyteEscapeBypass_QUERYARGUMENTS"
          action_to_use {
            block {}
          }
        }
        rule_action_override {
          name = "SQLiMultibyteEscapeBypass_BODY"
          action_to_use {
            block {}
          }
        }
        rule_action_override {
          name = "SQLiMultibyteEscapeBypass_HEADER"
          action_to_use {
            block {}
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "fleetsecSqli"
      sampled_requests_enabled   = true
    }
  }

  # Priority 4: AWSManagedRulesKnownBadInputsRuleSet Version_1.30. The eight Count rules are
  # overridden to BLOCK rule by rule (no global override).
  rule {
    name     = "managed-known-bad-inputs"
    priority = 4

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesKnownBadInputsRuleSet"
        vendor_name = "AWS"
        version     = "Version_1.30"

        rule_action_override {
          name = "ApacheMod_HTTP2"
          action_to_use {
            block {}
          }
        }
        rule_action_override {
          name = "Java4Shell_BODY"
          action_to_use {
            block {}
          }
        }
        rule_action_override {
          name = "Java4Shell_QUERYARGUMENTS"
          action_to_use {
            block {}
          }
        }
        rule_action_override {
          name = "Java4Shell_HEADER"
          action_to_use {
            block {}
          }
        }
        rule_action_override {
          name = "Java4Shell_AUTHORIZATION_HEADER"
          action_to_use {
            block {}
          }
        }
        rule_action_override {
          name = "Ruby2Shell_METHODOVERRIDE_HEADER"
          action_to_use {
            block {}
          }
        }
        rule_action_override {
          name = "Ruby2Shell_MethodOverride_BODY"
          action_to_use {
            block {}
          }
        }
        rule_action_override {
          name = "Ruby2Shell_MULTIPARTMETHOD"
          action_to_use {
            block {}
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "fleetsecKnownBadInputs"
      sampled_requests_enabled   = true
    }
  }

  # Priority 5: AWSManagedRulesCommonRuleSet Version_1.24. Every rule is Block; no rule is moved
  # to Count (no legitimate OpenAPI contract request matches one; see docs/terraform-baseline.md).
  rule {
    name     = "managed-common-rule-set"
    priority = 5

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesCommonRuleSet"
        vendor_name = "AWS"
        version     = "Version_1.24"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "fleetsecCommonRuleSet"
      sampled_requests_enabled   = true
    }
  }

  # Data protection: SUBSTITUTION on the authorization and cookie headers and on the plate, file,
  # url and next query arguments. It only masks the WAF outputs (logs and sampled requests); the
  # values still reach the origin and other logs are not sanitized.
  data_protection_config {
    data_protection {
      action = "SUBSTITUTION"
      field {
        field_type = "SINGLE_HEADER"
        field_keys = ["authorization"]
      }
    }
    data_protection {
      action = "SUBSTITUTION"
      field {
        field_type = "SINGLE_HEADER"
        field_keys = ["cookie"]
      }
    }
    data_protection {
      action = "SUBSTITUTION"
      field {
        field_type = "SINGLE_QUERY_ARGUMENT"
        field_keys = ["plate", "file", "url", "next"]
      }
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "fleetsecCloudfrontWebAcl"
    sampled_requests_enabled   = true
  }

  tags = merge(local.block4b_tags, { Name = local.waf_cloudfront_acl_name })
}

resource "aws_wafv2_web_acl" "alb" {
  name        = local.waf_alb_acl_name
  description = "${var.name_prefix} ALB regional web ACL (AWS managed rules only: no geo, no rate limit)"
  scope       = "REGIONAL"

  default_action {
    allow {}
  }

  # Priority 1: AWSManagedRulesSQLiRuleSet Version_2.7 (same four Count rules overridden to BLOCK).
  rule {
    name     = "managed-sqli"
    priority = 1

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesSQLiRuleSet"
        vendor_name = "AWS"
        version     = "Version_2.7"

        rule_action_override {
          name = "SQLiMultibyteEscapeBypass_URIPATH"
          action_to_use {
            block {}
          }
        }
        rule_action_override {
          name = "SQLiMultibyteEscapeBypass_QUERYARGUMENTS"
          action_to_use {
            block {}
          }
        }
        rule_action_override {
          name = "SQLiMultibyteEscapeBypass_BODY"
          action_to_use {
            block {}
          }
        }
        rule_action_override {
          name = "SQLiMultibyteEscapeBypass_HEADER"
          action_to_use {
            block {}
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "fleetsecSqli"
      sampled_requests_enabled   = true
    }
  }

  # Priority 2: AWSManagedRulesKnownBadInputsRuleSet Version_1.30 (same eight Count overrides).
  rule {
    name     = "managed-known-bad-inputs"
    priority = 2

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesKnownBadInputsRuleSet"
        vendor_name = "AWS"
        version     = "Version_1.30"

        rule_action_override {
          name = "ApacheMod_HTTP2"
          action_to_use {
            block {}
          }
        }
        rule_action_override {
          name = "Java4Shell_BODY"
          action_to_use {
            block {}
          }
        }
        rule_action_override {
          name = "Java4Shell_QUERYARGUMENTS"
          action_to_use {
            block {}
          }
        }
        rule_action_override {
          name = "Java4Shell_HEADER"
          action_to_use {
            block {}
          }
        }
        rule_action_override {
          name = "Java4Shell_AUTHORIZATION_HEADER"
          action_to_use {
            block {}
          }
        }
        rule_action_override {
          name = "Ruby2Shell_METHODOVERRIDE_HEADER"
          action_to_use {
            block {}
          }
        }
        rule_action_override {
          name = "Ruby2Shell_MethodOverride_BODY"
          action_to_use {
            block {}
          }
        }
        rule_action_override {
          name = "Ruby2Shell_MULTIPARTMETHOD"
          action_to_use {
            block {}
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "fleetsecKnownBadInputs"
      sampled_requests_enabled   = true
    }
  }

  # Priority 3: AWSManagedRulesCommonRuleSet Version_1.24 with no override (every rule stays Block).
  rule {
    name     = "managed-common-rule-set"
    priority = 3

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesCommonRuleSet"
        vendor_name = "AWS"
        version     = "Version_1.24"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "fleetsecCommonRuleSet"
      sampled_requests_enabled   = true
    }
  }

  data_protection_config {
    data_protection {
      action = "SUBSTITUTION"
      field {
        field_type = "SINGLE_HEADER"
        field_keys = ["authorization"]
      }
    }
    data_protection {
      action = "SUBSTITUTION"
      field {
        field_type = "SINGLE_HEADER"
        field_keys = ["cookie"]
      }
    }
    data_protection {
      action = "SUBSTITUTION"
      field {
        field_type = "SINGLE_QUERY_ARGUMENT"
        field_keys = ["plate", "file", "url", "next"]
      }
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "fleetsecAlbWebAcl"
    sampled_requests_enabled   = true
  }

  tags = merge(local.block4b_tags, { Name = local.waf_alb_acl_name })
}

resource "aws_wafv2_web_acl_association" "alb" {
  resource_arn = aws_lb.main.arn
  web_acl_arn  = aws_wafv2_web_acl.alb.arn
}

resource "aws_cloudwatch_log_group" "waf_cloudfront" {
  name              = local.waf_cloudfront_log_group_name
  retention_in_days = 365
  kms_key_id        = aws_kms_key.logs.arn
  tags              = merge(local.block4b_tags, { Name = local.waf_cloudfront_log_group_name })
}

resource "aws_cloudwatch_log_group" "waf_alb" {
  name              = local.waf_alb_log_group_name
  retention_in_days = 365
  kms_key_id        = aws_kms_key.logs.arn
  tags              = merge(local.block4b_tags, { Name = local.waf_alb_log_group_name })
}

# Explicit CloudWatch Logs resource policy for delivery.logs.amazonaws.com. The official form uses
# logs:CreateLogStream and logs:PutLogEvents on the log groups and restricts the delivery with the
# aws:SourceAccount and aws:SourceArn conditions.
resource "aws_cloudwatch_log_resource_policy" "waf_logs" {
  policy_name = "${var.name_prefix}-waf-logs"

  policy_document = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "WAFLogDeliveryWrite"
        Effect = "Allow"
        Principal = {
          Service = "delivery.logs.amazonaws.com"
        }
        Action = [
          "logs:CreateLogStream",
          "logs:PutLogEvents",
        ]
        Resource = [
          "${local.waf_cloudfront_log_group_arn}:*",
          "${local.waf_alb_log_group_arn}:*",
        ]
        Condition = {
          StringEquals = {
            "aws:SourceAccount" = var.account_id
          }
          ArnLike = {
            "aws:SourceArn" = local.waf_delivery_source_arn_scope
          }
        }
      },
    ]
  })
}

# No logging_filter: per the WAFv2 LoggingConfiguration API reference LoggingFilter is optional and,
# when omitted, AWS WAF logs every request it inspects (all actions, no drop behavior).
resource "aws_wafv2_web_acl_logging_configuration" "cloudfront" {
  resource_arn            = aws_wafv2_web_acl.cloudfront.arn
  log_destination_configs = [aws_cloudwatch_log_group.waf_cloudfront.arn]
}

resource "aws_wafv2_web_acl_logging_configuration" "alb" {
  resource_arn            = aws_wafv2_web_acl.alb.arn
  log_destination_configs = [aws_cloudwatch_log_group.waf_alb.arn]
}
