resource "aws_vpc" "main" {
  #checkov:skip=CKV2_AWS_12:negative test fixture: default SG ingress is intentional
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = merge(local.common_tags, { Name = "${var.name_prefix}-vpc" })
}

resource "aws_internet_gateway" "main" {
  vpc_id = aws_vpc.main.id
  tags   = merge(local.common_tags, { Name = "${var.name_prefix}-igw" })
}

resource "aws_subnet" "public" {
  count = local.subnet_count

  vpc_id                  = aws_vpc.main.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, count.index)
  availability_zone_id    = var.az_ids[count.index]
  map_public_ip_on_launch = false
  tags                    = merge(local.common_tags, { Name = "${var.name_prefix}-public-${count.index}", Tier = "public" })
}

resource "aws_subnet" "app" {
  count = local.subnet_count

  vpc_id               = aws_vpc.main.id
  cidr_block           = cidrsubnet(var.vpc_cidr, 8, 10 + count.index)
  availability_zone_id = var.az_ids[count.index]
  tags                 = merge(local.common_tags, { Name = "${var.name_prefix}-app-${count.index}", Tier = "app" })
}

resource "aws_subnet" "data" {
  count = local.subnet_count

  vpc_id               = aws_vpc.main.id
  cidr_block           = cidrsubnet(var.vpc_cidr, 8, 20 + count.index)
  availability_zone_id = var.az_ids[count.index]
  tags                 = merge(local.common_tags, { Name = "${var.name_prefix}-data-${count.index}", Tier = "data" })
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.main.id
  tags   = merge(local.common_tags, { Name = "${var.name_prefix}-public-rt", Tier = "public" })
}

resource "aws_route" "public_internet" {
  route_table_id         = aws_route_table.public.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.main.id
}

# App and data subnets have no route to the internet: their route tables only carry the local route.
resource "aws_route_table" "app" {
  vpc_id = aws_vpc.main.id
  tags   = merge(local.common_tags, { Name = "${var.name_prefix}-app-rt", Tier = "app" })
}

resource "aws_route_table" "data" {
  vpc_id = aws_vpc.main.id
  tags   = merge(local.common_tags, { Name = "${var.name_prefix}-data-rt", Tier = "data" })
}

resource "aws_route_table_association" "public" {
  count = local.subnet_count

  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

resource "aws_route_table_association" "app" {
  count = local.subnet_count

  subnet_id      = aws_subnet.app[count.index].id
  route_table_id = aws_route_table.app.id
}

resource "aws_route_table_association" "data" {
  count = local.subnet_count

  subnet_id      = aws_subnet.data[count.index].id
  route_table_id = aws_route_table.data.id
}

# The VPC default security group is managed with no ingress and no egress rules.
resource "aws_default_security_group" "default" {
  vpc_id = aws_vpc.main.id
  tags   = merge(local.common_tags, { Name = "${var.name_prefix}-default-sg" })

  dynamic "ingress" {
    for_each = var.negative_default_sg_ingress_enabled ? [1] : []
    content {
      description = "negative test fixture: default SG ingress rule from private range"
      from_port   = 443
      to_port     = 443
      protocol    = "tcp"
      cidr_blocks = ["10.20.0.0/16"]
    }
  }
}

# Data tier NACL: no ingress and no egress rules (deny all) until block 4b adds RDS.
resource "aws_network_acl" "data" {
  vpc_id     = aws_vpc.main.id
  subnet_ids = aws_subnet.data[*].id
  tags       = merge(local.common_tags, { Name = "${var.name_prefix}-data-nacl", Tier = "data" })
}
