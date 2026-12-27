# D3 control fixture: a restricted security group must pass Checkov CKV_AWS_24/25.
resource "aws_security_group" "safe_restricted" {
  name = "safe-restricted"
  ingress {
    description = "HTTPS from private network only"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}
