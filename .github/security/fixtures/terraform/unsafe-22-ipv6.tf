# D3 control fixture: ::/0 on TCP 22 must fail Checkov CKV_AWS_24.
resource "aws_security_group" "unsafe_ssh_ipv6" {
  name = "unsafe-ssh-ipv6"
  ingress {
    description      = "intentionally open SSH IPv6 for fixture"
    from_port        = 22
    to_port          = 22
    protocol         = "tcp"
    ipv6_cidr_blocks = ["::/0"]
  }
}
