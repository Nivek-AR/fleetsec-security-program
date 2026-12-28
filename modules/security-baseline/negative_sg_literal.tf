resource "aws_security_group" "negative_open_ssh_literal" {
  name        = "${var.name_prefix}-negative-open-ssh-literal"
  description = "Negative test fixture: literal port 22 open to 0.0.0.0/0"

  ingress {
    description = "intentionally open SSH with a literal port"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "restricted egress"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.20.0.0/16"]
  }

  #checkov:skip=CKV2_AWS_5:negative test fixture is intentionally not attached to compute
}
