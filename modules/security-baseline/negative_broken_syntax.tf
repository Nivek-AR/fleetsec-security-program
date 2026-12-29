resource "aws_security_group" "negative_broken_syntax" {
  name = "${var.name_prefix}-negative-broken-syntax"
