# Block 4c: Security Hub in us-east-1 with the two standards required by the ficha.
# Standard ARNs are the official Security Hub CSPM ARNs:
# - AWS Foundational Security Best Practices v1.0.0
# - CIS AWS Foundations Benchmark v1.4.0 (the ficha version; AWS currently recommends v5.0.0).

resource "aws_securityhub_account" "main" {
  enable_default_standards = false
}

resource "aws_securityhub_standards_subscription" "fsbp_v100" {
  standards_arn = "arn:aws:securityhub:${var.aws_region}::standards/aws-foundational-security-best-practices/v/1.0.0"

  depends_on = [aws_securityhub_account.main]
}

resource "aws_securityhub_standards_subscription" "cis_v140" {
  standards_arn = "arn:aws:securityhub:${var.aws_region}::standards/cis-aws-foundations-benchmark/v/1.4.0"

  depends_on = [aws_securityhub_account.main]
}
