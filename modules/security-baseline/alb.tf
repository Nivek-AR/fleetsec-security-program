# Internal Application Load Balancer behind CloudFront VPC Origins.
#   * Only HTTPS 443 is exposed, with the hardened TLS 1.2+ post-quantum policy and the origin
#     certificate validated by ACM DNS validation. There is no HTTP listener.
#   * The ALB security group accepts TCP/443 only from the CloudFront origin-facing managed prefix
#     list (mandatory validated variable) and has no other ingress. Egress is only one rule to the
#     tasks security group on TCP/8080; there are no CIDR rules.
#   * The tasks security group accepts TCP/8080 only from the ALB security group.
#   * ALB access logs are intentionally not enabled: accepted risk CKV_AWS_91 (URIs may contain
#     personal data, Ley 1581; WAF logging in 4b-2b does not replace ALB operational data).
#   * The target group health check GET /api/v1/health/ready returns 503 when the process is live
#     but not ready (initial readiness check incomplete or a permanent DynamoDB operation failure);
#     the ALB keeps the task out of rotation while that endpoint does not return 200.

resource "aws_security_group" "alb" {
  name        = "${var.name_prefix}-alb"
  description = "${var.name_prefix} ALB, HTTPS 443 only from the CloudFront origin-facing prefix list"
  vpc_id      = aws_vpc.main.id
  ingress     = []
  egress      = []
  tags        = merge(local.block4b_tags, { Name = "${var.name_prefix}-alb" })
}

resource "aws_vpc_security_group_ingress_rule" "alb_https_from_cloudfront" {
  security_group_id = aws_security_group.alb.id
  prefix_list_id    = var.cloudfront_prefix_list_id
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
  description       = "HTTPS from the CloudFront origin-facing managed prefix list"
}

resource "aws_vpc_security_group_egress_rule" "alb_to_tasks_http" {
  security_group_id            = aws_security_group.alb.id
  referenced_security_group_id = aws_security_group.tasks.id
  from_port                    = 8080
  to_port                      = 8080
  ip_protocol                  = "tcp"
  description                  = "HTTP to the ECS tasks security group on 8080"
}

resource "aws_vpc_security_group_ingress_rule" "tasks_http_from_alb" {
  security_group_id            = aws_security_group.tasks.id
  referenced_security_group_id = aws_security_group.alb.id
  from_port                    = 8080
  to_port                      = 8080
  ip_protocol                  = "tcp"
  description                  = "HTTP 8080 only from the ALB security group"
}

resource "aws_lb" "main" {
  #checkov:skip=CKV_AWS_91: Accepted risk (not a false positive): ALB access logs are not enabled to avoid storing request URIs with personal data (Ley 1581) and because the work item does not require them; WAF logging in 4b-2b provides security telemetry but does not replace ALB operational data, which remains residual risk. Owner: Kevin Avilez. Approved: 2026-12-29. Reference: docs/security-pipeline.md B4-13; Ley 1581 de 2012.
  name                       = "${var.name_prefix}-alb"
  internal                   = true
  load_balancer_type         = "application"
  security_groups            = [aws_security_group.alb.id]
  subnets                    = aws_subnet.app[*].id
  enable_deletion_protection = true
  drop_invalid_header_fields = true
  xff_header_processing_mode = "preserve"
  tags                       = merge(local.block4b_tags, { Name = "${var.name_prefix}-alb" })
}

resource "aws_lb_target_group" "app" {
  name        = "${var.name_prefix}-api"
  port        = 8080
  protocol    = "HTTP"
  target_type = "ip"
  vpc_id      = aws_vpc.main.id

  health_check {
    enabled             = true
    path                = "/api/v1/health/ready"
    protocol            = "HTTP"
    port                = "traffic-port"
    matcher             = "200"
    interval            = 30
    timeout             = 5
    healthy_threshold   = 2
    unhealthy_threshold = 2
  }

  tags = merge(local.block4b_tags, { Name = "${var.name_prefix}-api" })
}

resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.main.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
  certificate_arn   = aws_acm_certificate_validation.origin.certificate_arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}
