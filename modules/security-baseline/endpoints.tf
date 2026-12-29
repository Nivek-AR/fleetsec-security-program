# Private VPC endpoints (no NAT). Interface endpoints for ECR API, ECR Docker, CloudWatch Logs
# and Secrets Manager with private DNS and port 443 reachable only from the tasks security
# group; gateway endpoints for S3 and DynamoDB associated only with the app route tables.
#
# Security groups:
#   * endpoints SG: ingress 443 only from the tasks SG, no egress.
#   * tasks SG: egress only to the endpoints SG (443) and to the S3 and DynamoDB gateway
#     endpoint prefix lists; no 0.0.0.0/0 and no DNS rule. AWS documents that traffic to the
#     Route 53 Resolver (VPC DNS) cannot be filtered by security groups or network ACLs
#     (https://docs.aws.amazon.com/vpc/latest/userguide/AmazonDNS-concepts.html), so this is
#     not presented as an exfiltration control.
#   * RDS SG (rds.tf): no rules at all.

resource "aws_security_group" "endpoints" {
  name        = local.endpoints_sg_name
  description = "${var.name_prefix} interface VPC endpoints, 443 only from the tasks security group"
  vpc_id      = aws_vpc.main.id
  ingress     = []
  egress      = []
  tags        = merge(local.block4b_tags, { Name = local.endpoints_sg_name })
}

resource "aws_security_group" "tasks" {
  #checkov:skip=CKV2_AWS_5: Temporary staged IaC exception. The task security group is intentionally unattached in PR 4b-1 because the ECS service is out of scope. PR 4b-2 must attach it through the ECS service network_configuration and remove this exception. Owner: Kevin Avilez. Approved: 2026-12-28.
  name        = local.tasks_sg_name
  description = "${var.name_prefix} ECS tasks, ingress only from ALB 8080 and egress only to VPC endpoints and gateway prefix lists"
  vpc_id      = aws_vpc.main.id
  ingress     = []
  egress      = []
  tags        = merge(local.block4b_tags, { Name = local.tasks_sg_name })
}

resource "aws_vpc_security_group_ingress_rule" "endpoints_https_from_tasks" {
  security_group_id            = aws_security_group.endpoints.id
  referenced_security_group_id = aws_security_group.tasks.id
  from_port                    = 443
  to_port                      = 443
  ip_protocol                  = "tcp"
  description                  = "HTTPS to interface endpoints only from the ECS tasks security group"
}

resource "aws_vpc_security_group_egress_rule" "tasks_to_endpoints_https" {
  security_group_id            = aws_security_group.tasks.id
  referenced_security_group_id = aws_security_group.endpoints.id
  from_port                    = 443
  to_port                      = 443
  ip_protocol                  = "tcp"
  description                  = "HTTPS to the interface endpoints security group"
}

resource "aws_vpc_security_group_egress_rule" "tasks_to_s3_gateway" {
  security_group_id = aws_security_group.tasks.id
  prefix_list_id    = aws_vpc_endpoint.s3.prefix_list_id
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
  description       = "HTTPS to the S3 gateway endpoint prefix list"
}

resource "aws_vpc_security_group_egress_rule" "tasks_to_dynamodb_gateway" {
  security_group_id = aws_security_group.tasks.id
  prefix_list_id    = aws_vpc_endpoint.dynamodb.prefix_list_id
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
  description       = "HTTPS to the DynamoDB gateway endpoint prefix list"
}

resource "aws_vpc_endpoint" "ecr_api" {
  vpc_id              = aws_vpc.main.id
  service_name        = "com.amazonaws.${var.aws_region}.ecr.api"
  vpc_endpoint_type   = "Interface"
  private_dns_enabled = true
  subnet_ids          = aws_subnet.app[*].id
  security_group_ids  = [aws_security_group.endpoints.id]
  tags                = merge(local.block4b_tags, { Name = "${var.name_prefix}-ecr-api" })
}

resource "aws_vpc_endpoint" "ecr_dkr" {
  vpc_id              = aws_vpc.main.id
  service_name        = "com.amazonaws.${var.aws_region}.ecr.dkr"
  vpc_endpoint_type   = "Interface"
  private_dns_enabled = true
  subnet_ids          = aws_subnet.app[*].id
  security_group_ids  = [aws_security_group.endpoints.id]
  tags                = merge(local.block4b_tags, { Name = "${var.name_prefix}-ecr-dkr" })
}

resource "aws_vpc_endpoint" "logs" {
  vpc_id              = aws_vpc.main.id
  service_name        = "com.amazonaws.${var.aws_region}.logs"
  vpc_endpoint_type   = "Interface"
  private_dns_enabled = true
  subnet_ids          = aws_subnet.app[*].id
  security_group_ids  = [aws_security_group.endpoints.id]
  tags                = merge(local.block4b_tags, { Name = "${var.name_prefix}-logs" })
}

resource "aws_vpc_endpoint" "secretsmanager" {
  vpc_id              = aws_vpc.main.id
  service_name        = "com.amazonaws.${var.aws_region}.secretsmanager"
  vpc_endpoint_type   = "Interface"
  private_dns_enabled = true
  subnet_ids          = aws_subnet.app[*].id
  security_group_ids  = [aws_security_group.endpoints.id]
  tags                = merge(local.block4b_tags, { Name = "${var.name_prefix}-secretsmanager" })
}

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.main.id
  service_name      = "com.amazonaws.${var.aws_region}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.app.id]
  tags              = merge(local.block4b_tags, { Name = "${var.name_prefix}-s3" })
}

resource "aws_vpc_endpoint" "dynamodb" {
  vpc_id            = aws_vpc.main.id
  service_name      = "com.amazonaws.${var.aws_region}.dynamodb"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.app.id]
  tags              = merge(local.block4b_tags, { Name = "${var.name_prefix}-dynamodb" })
}
