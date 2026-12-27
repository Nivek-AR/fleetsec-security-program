# D3 control fixture: 0.0.0.0/0 on TCP 3389 must fail Checkov CKV_AWS_25.
resource "aws_security_group" "unsafe_rdp_ipv4" {
  name = "unsafe-rdp-ipv4"
  ingress {
    description = "intentionally open RDP for fixture"
    from_port   = 3389
    to_port     = 3389
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
