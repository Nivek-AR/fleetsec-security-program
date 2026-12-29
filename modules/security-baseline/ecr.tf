# Private ECR repository for the FleetSec API image. Tags are immutable, images are
# scanned on push, encryption uses the ECR CMK and no mutable ":latest" tag is used
# (the task definition references an immutable tag validated by var.image_tag).
resource "aws_ecr_repository" "api" {
  name                 = local.ecr_repository_name
  image_tag_mutability = "IMMUTABLE"
  force_delete         = false

  image_scanning_configuration {
    scan_on_push = true
  }

  encryption_configuration {
    encryption_type = "KMS"
    kms_key         = aws_kms_key.ecr.arn
  }

  tags = merge(local.block4b_tags, { Name = local.ecr_repository_name })
}
