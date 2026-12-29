# Public ACM certificates with DNS validation in the module region (us-east-1):
#   * viewer certificate for CloudFront (CloudFront requires its viewer certificate in us-east-1)
#   * origin certificate for the internal ALB HTTPS listener
# Validation CNAME records are created in the supplied public hosted zone without any data source.
# No wildcard names are allowed (validated variables) and no DNS record points to the ALB.
# Real certificate issuance is N/A operational: this PR has no AWS account and performs no apply.

resource "aws_acm_certificate" "viewer" {
  domain_name       = var.viewer_domain_name
  validation_method = "DNS"
  tags              = merge(local.block4b_tags, { Name = var.viewer_domain_name })

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_route53_record" "viewer_validation" {
  zone_id         = var.hosted_zone_id
  name            = tolist(aws_acm_certificate.viewer.domain_validation_options)[0].resource_record_name
  type            = tolist(aws_acm_certificate.viewer.domain_validation_options)[0].resource_record_type
  records         = [tolist(aws_acm_certificate.viewer.domain_validation_options)[0].resource_record_value]
  ttl             = 300
  allow_overwrite = true
}

resource "aws_acm_certificate_validation" "viewer" {
  certificate_arn         = aws_acm_certificate.viewer.arn
  validation_record_fqdns = [aws_route53_record.viewer_validation.fqdn]

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_acm_certificate" "origin" {
  domain_name       = var.origin_domain_name
  validation_method = "DNS"
  tags              = merge(local.block4b_tags, { Name = var.origin_domain_name })

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_route53_record" "origin_validation" {
  zone_id         = var.hosted_zone_id
  name            = tolist(aws_acm_certificate.origin.domain_validation_options)[0].resource_record_name
  type            = tolist(aws_acm_certificate.origin.domain_validation_options)[0].resource_record_type
  records         = [tolist(aws_acm_certificate.origin.domain_validation_options)[0].resource_record_value]
  ttl             = 300
  allow_overwrite = true
}

resource "aws_acm_certificate_validation" "origin" {
  certificate_arn         = aws_acm_certificate.origin.arn
  validation_record_fqdns = [aws_route53_record.origin_validation.fqdn]

  lifecycle {
    create_before_destroy = true
  }
}
