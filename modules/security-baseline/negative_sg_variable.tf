resource "aws_security_group" "negative_open_ssh_variable" {
  name        = "${var.name_prefix}-negative-open-ssh-variable"
  description = "Negative test fixture: variable port 22 open to 0.0.0.0/0"

  ingress {
    description = "intentionally open SSH with a variable port"
    from_port   = var.negative_ssh_port
    to_port     = var.negative_ssh_port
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
