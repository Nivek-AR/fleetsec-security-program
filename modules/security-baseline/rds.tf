# RDS PostgreSQL instance required by the deliverable without an application consumer.
# The application still run on SQLite: no ECS task reads the master secret (see ecs.tf).
# The data tier NACL stays deny-all and the RDS security group has no ingress or egress rules.
# Instance class: db.m9g.large is listed by AWS "Supported DB engines for DB instance classes"
# as supporting PostgreSQL ... 18.1 and higher (18.7 is available per the RDS for PostgreSQL
# release notes); "Multi-AZ DB instance deployments for Amazon RDS" documents PostgreSQL with
# the Amazon failover technology and no instance class restriction for Multi-AZ DB instances.

resource "aws_db_parameter_group" "postgres18" {
  name        = local.rds_parameter_group_name
  family      = "postgres18"
  description = "${var.name_prefix} PostgreSQL 18 parameters (TLS enforced, minimal connection and DDL logging)"

  parameter {
    name  = "rds.force_ssl"
    value = "1"
  }

  parameter {
    name  = "log_connections"
    value = "1"
  }

  # log_statement=ddl is minimal statement logging, not an operations audit trail:
  # full audit (pgAudit) and the fact that DDL statements may contain sensitive data
  # are tracked as a backlog limitation.
  parameter {
    name  = "log_statement"
    value = "ddl"
  }

  tags = merge(local.block4b_tags, { Name = local.rds_parameter_group_name })
}

resource "aws_db_subnet_group" "data" {
  name       = local.rds_subnet_group_name
  subnet_ids = aws_subnet.data[*].id
  tags       = merge(local.block4b_tags, { Name = local.rds_subnet_group_name, Tier = "data" })
}

# RDS security group: no ingress and no egress rules (data tier is deny-all; RDS has no
# application consumer in block 4b-1).
resource "aws_security_group" "rds" {
  name        = "${var.name_prefix}-rds"
  description = "${var.name_prefix} RDS security group with no ingress or egress rules"
  vpc_id      = aws_vpc.main.id
  ingress     = []
  egress      = []
  tags        = merge(local.block4b_tags, { Name = "${var.name_prefix}-rds", Tier = "data" })
}

resource "aws_cloudwatch_log_group" "rds_postgresql" {
  name              = local.rds_log_group_name
  retention_in_days = 365
  kms_key_id        = aws_kms_key.logs.arn
  tags              = merge(local.block4b_tags, { Name = local.rds_log_group_name })
}

# Enhanced Monitoring role required by Checkov CKV_AWS_118 without an inline skip.
# AWS RDS User Guide - Setting up and enabling Enhanced Monitoring - Protecting against
# the confused deputy problem (USER_Monitoring.OS.Enabling.html#USER_Monitoring.OS.confused-deputy):
# the trusted entity is monitoring.rds.amazonaws.com; AWS recommends aws:SourceArn with the
# full DB instance ARN and aws:SourceAccount with the same account ID, both exact.
resource "aws_iam_role" "rds_monitoring" {
  name = local.rds_monitoring_role_name

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "RdsEnhancedMonitoringAssumeRole"
        Effect    = "Allow"
        Principal = { Service = "monitoring.rds.amazonaws.com" }
        Action    = "sts:AssumeRole"
        Condition = {
          StringEquals = {
            "aws:SourceAccount" = var.account_id
          }
          ArnEquals = {
            "aws:SourceArn" = local.rds_instance_arn
          }
        }
      }
    ]
  })

  tags = merge(local.block4b_tags, { Name = local.rds_monitoring_role_name })
}

resource "aws_iam_role_policy_attachment" "rds_monitoring" {
  role       = aws_iam_role.rds_monitoring.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonRDSEnhancedMonitoringRole"
}

resource "aws_db_instance" "main" {
  identifier     = local.rds_identifier
  engine         = "postgres"
  engine_version = "18.7"
  instance_class = "db.m9g.large"

  allocated_storage     = 20
  max_allocated_storage = 0
  storage_type          = "gp3"
  storage_encrypted     = true
  kms_key_id            = aws_kms_key.rds.arn

  multi_az                   = true
  publicly_accessible        = false
  network_type               = "IPV4"
  db_subnet_group_name       = aws_db_subnet_group.data.name
  vpc_security_group_ids     = [aws_security_group.rds.id]
  parameter_group_name       = aws_db_parameter_group.postgres18.name
  port                       = 5432
  ca_cert_identifier         = "rds-ca-rsa2048-g1"
  auto_minor_version_upgrade = true

  username                      = "fleetsec"
  db_name                       = "fleetsec"
  manage_master_user_password   = true
  master_user_secret_kms_key_id = aws_kms_key.rds.arn

  backup_retention_period   = 7
  deletion_protection       = true
  skip_final_snapshot       = false
  final_snapshot_identifier = "${local.rds_identifier}-final"
  copy_tags_to_snapshot     = true

  iam_database_authentication_enabled = true
  enabled_cloudwatch_logs_exports     = ["postgresql"]
  monitoring_interval                 = 60
  monitoring_role_arn                 = aws_iam_role.rds_monitoring.arn

  # CloudWatch Database Insights Standard mode with Performance Insights enabled,
  # encrypted with the RDS CMK and the default 7-day retention (AWS RDS User Guide,
  # "Turning on the Standard mode of Database Insights for Amazon RDS": the retention
  # period must be at least 7 days and Performance Insights encrypts with the KMS key).
  database_insights_mode                = "standard"
  performance_insights_enabled          = true
  performance_insights_kms_key_id       = aws_kms_key.rds.arn
  performance_insights_retention_period = 7

  tags = merge(local.block4b_tags, { Name = local.rds_identifier, Tier = "data" })

  depends_on = [aws_cloudwatch_log_group.rds_postgresql]
}

# Managed rotation for the RDS master user secret (30 days, no rotation_lambda_arn:
# RDS rotates its managed secret without a customer Lambda).
resource "aws_secretsmanager_secret_rotation" "rds_master" {
  secret_id = aws_db_instance.main.master_user_secret[0].secret_arn

  rotation_rules {
    automatically_after_days = 30
  }
}
