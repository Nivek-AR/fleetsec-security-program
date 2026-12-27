# D3 control fixture: ::/0 on TCP 3389 must fail Checkov CKV_AWS_25.
resource "aws_security_group" "unsafe_rdp_ipv6" {
  name = "unsafe-rdp-ipv6"
  ingress {
    description      = "intentionally open RDP IPv6 for fixture"
    from_port        = 3389
    to_port          = 3389
    protocol         = "tcp"
    ipv6_cidr_blocks = ["::/0"]
  }
}
