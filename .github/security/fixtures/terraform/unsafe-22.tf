# D3 control fixture: 0.0.0.0/0 on TCP 22 must fail Checkov CKV_AWS_24.
resource "aws_security_group" "unsafe_ssh_ipv4" {
  name = "unsafe-ssh-ipv4"
  ingress {
    description = "intentionally open SSH for fixture"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
