# ECS cluster, Fargate task definition and Fargate service in block 4b-2a.
# The service uses platform_version LATEST (compatible with the cluster Fargate ephemeral storage
# CMK, which requires platform version 1.4.0 or later), deployment 100/0, one desired task in the
# app subnets without public IP and the tasks security group. ECS Exec stays disabled because it is
# incompatible with the task definition readonlyRootFilesystem.
#
# SQLite limitation: the application keeps using SQLite inside the task with an ephemeral
# volume at /app/data. One task is planned, there is no shared persistence between tasks and
# the application data is lost when the task restarts. The task definition references the
# RDS-managed master secret and the FleetPay secret (values injected by the execution role),
# but the app today uses SQLite and does not consume the RDS credential or FleetPay in AWS;
# migrating the app to PostgreSQL is tracked in the block 4 backlog.

resource "aws_cloudwatch_log_group" "ecs_app" {
  name              = local.ecs_task_log_group_name
  retention_in_days = 365
  kms_key_id        = aws_kms_key.logs.arn
  tags              = merge(local.block4b_tags, { Name = local.ecs_task_log_group_name })
}

resource "aws_cloudwatch_log_group" "ecs_exec" {
  name              = local.ecs_exec_log_group_name
  retention_in_days = 365
  kms_key_id        = aws_kms_key.logs.arn
  tags              = merge(local.block4b_tags, { Name = local.ecs_exec_log_group_name })
}

resource "aws_ecs_cluster" "main" {
  name = local.ecs_cluster_name

  setting {
    name  = "containerInsights"
    value = "enabled"
  }

  # ECS Exec remains disabled: the service that would set enable_execute_command does not
  # exist in 4b-1 and 4b-2 must keep it false. The execute_command_configuration block exists
  # only because Checkov CKV_AWS_223/CKV_AWS_224 require cluster logging and KMS encryption
  # configuration for ECS Exec sessions without skips. ECS Exec is not compatible with the
  # task definition's readonlyRootFilesystem: AWS ECS Developer Guide - Monitor Amazon ECS
  # containers with ECS Exec (ecs-exec.html, Considerations) states the SSM agent needs a
  # writable container file system and "making the root file system read-only using the
  # readonlyRootFilesystem task definition parameter ... isn't supported". Managed storage
  # encrypts Fargate ephemeral storage with the ECS CMK.
  configuration {
    execute_command_configuration {
      logging    = "OVERRIDE"
      kms_key_id = aws_kms_key.ecs.arn

      log_configuration {
        cloud_watch_log_group_name     = aws_cloudwatch_log_group.ecs_exec.name
        cloud_watch_encryption_enabled = true
      }
    }

    managed_storage_configuration {
      fargate_ephemeral_storage_kms_key_id = aws_kms_key.ecs.arn
    }
  }

  tags = merge(local.block4b_tags, { Name = local.ecs_cluster_name })
}

resource "aws_ecs_task_definition" "app" {
  family                   = "${var.name_prefix}-api"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = "512"
  memory                   = "1024"
  execution_role_arn       = aws_iam_role.ecs_execution.arn
  task_role_arn            = aws_iam_role.ecs_task.arn

  # The image built by docker/Dockerfile.secure is a linux/amd64 image (mcr.microsoft.com
  # .NET 10 base images built on amd64 CI runners), so the runtime platform is X86_64.
  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = "X86_64"
  }

  # Ephemeral Fargate volumes: /app/data for the SQLite database and /tmp for the .NET
  # runtime temporary files. The image declares both paths as VOLUME so the non-root app
  # user owns the mounted volumes.
  volume {
    name = "app-data"
  }

  volume {
    name = "tmp"
  }

  container_definitions = jsonencode([
    {
      name                   = "app"
      image                  = local.ecs_image_uri
      essential              = true
      readonlyRootFilesystem = true
      privileged             = false

      portMappings = [
        {
          containerPort = 8080
          hostPort      = 8080
          protocol      = "tcp"
        }
      ]

      # Real code environment variables that enable the shared DynamoDB rate limiter.
      # No local lab variables (no DYNAMODB_SERVICE_URL, no broker URLs, no *-sim hosts).
      environment = [
        { name = "RATE_LIMIT_STORE", value = "dynamodb" },
        { name = "DYNAMODB_TABLE", value = local.dynamodb_table_name },
        { name = "AWS_REGION", value = var.aws_region },
        { name = "FLEETSEC_DB", value = "/app/data/fleetsec.db" },
        { name = "TRUSTED_PROXY_NETWORKS", value = local.app_subnet_cidrs },
        { name = "FORWARDED_HEADERS_LIMIT", value = "1" },
      ]

      # Secrets are referenced by ARN only; no values exist in Terraform, plans, state or Git.
      # FLEETSEC_DB_CREDENTIALS receives the RDS-managed master secret JSON (app currently on
      # SQLite, does not consume it); FLEETPAY_API_KEY is injected for the FleetPay external
      # credential modeled without a value, not consumed by the app in AWS in this baseline.
      secrets = [
        { name = "JWT_SIGNING_KEY", valueFrom = aws_secretsmanager_secret.jwt_signing_key.arn },
        { name = "AUTH_ACCOUNT_HMAC_KEY", valueFrom = aws_secretsmanager_secret.auth_account_hmac_key.arn },
        { name = "FLEETPAY_API_KEY", valueFrom = aws_secretsmanager_secret.fleetpay_api_key.arn },
        { name = "FLEETSEC_DB_CREDENTIALS", valueFrom = aws_db_instance.main.master_user_secret[0].secret_arn },
      ]

      mountPoints = [
        { sourceVolume = "app-data", containerPath = "/app/data", readOnly = false },
        { sourceVolume = "tmp", containerPath = "/tmp", readOnly = false },
      ]

      logConfiguration = {
        logDriver = "awslogs"
        options = {
          "awslogs-group"         = aws_cloudwatch_log_group.ecs_app.name
          "awslogs-region"        = var.aws_region
          "awslogs-stream-prefix" = "app"
        }
      }
    }
  ])

  tags       = merge(local.block4b_tags, { Name = "${var.name_prefix}-api" })
  depends_on = [aws_cloudwatch_log_group.ecs_app]
}

resource "aws_ecs_service" "app" {
  name                   = "${var.name_prefix}-api"
  cluster                = aws_ecs_cluster.main.id
  task_definition        = aws_ecs_task_definition.app.arn
  desired_count          = 1
  launch_type            = "FARGATE"
  platform_version       = "LATEST"
  enable_execute_command = false

  deployment_maximum_percent         = 100
  deployment_minimum_healthy_percent = 0

  # Startup budget: the task fetches secrets, initializes SQLite and runs the initial readiness
  # probe before it can answer the ALB target group health check.
  health_check_grace_period_seconds = 60

  network_configuration {
    subnets          = aws_subnet.app[*].id
    security_groups  = [aws_security_group.tasks.id]
    assign_public_ip = false
  }

  load_balancer {
    target_group_arn = aws_lb_target_group.app.arn
    container_name   = "app"
    container_port   = 8080
  }

  tags       = merge(local.block4b_tags, { Name = "${var.name_prefix}-api" })
  depends_on = [aws_lb_listener.https, aws_iam_role_policy.ecs_execution_secrets]
}
