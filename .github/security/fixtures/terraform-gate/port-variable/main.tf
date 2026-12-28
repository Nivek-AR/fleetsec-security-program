# Gate fixture: SSH open to the world with a non-literal port.
# Checkov 3.4.17 does not flag this construct (CKV_AWS_24 false negative on non-literal ports);
# the plan gate must flag it after the plan resolves var.ssh_port (passed as -var ssh_port=22).
variable "ssh_port" {
  type = number
}

resource "aws_security_group" "unsafe_port_variable" {
  name = "unsafe-port-variable"

  ingress {
    description = "intentionally open SSH with a variable port"
    from_port   = var.ssh_port
    to_port     = var.ssh_port
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = []
  }
}
