resource "aws_s3_account_public_access_block" "main" {
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

locals {
  logs_bucket_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # Amazon S3 User Guide - Restrict access to only HTTPS requests (aws:SecureTransport).
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          local.logs_bucket_arn,
          "${local.logs_bucket_arn}/*",
        ]
        Condition = {
          Bool = {
            "aws:SecureTransport" = "false"
          }
        }
      },
      {
        # AWS CloudTrail User Guide - Amazon S3 bucket policy for CloudTrail (aws:SourceArn of the trail).
        Sid       = "AWSCloudTrailAclCheck"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = local.logs_bucket_arn
        Condition = {
          StringEquals = {
            "aws:SourceArn" = local.trail_arn
          }
        }
      },
      {
        Sid       = "AWSCloudTrailWrite"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${local.logs_bucket_arn}/AWSLogs/${var.account_id}/*"
        Condition = {
          StringEquals = {
            "s3:x-amz-acl"  = "bucket-owner-full-control"
            "aws:SourceArn" = local.trail_arn
          }
        }
      },
      {
        # Amazon VPC User Guide - Amazon S3 bucket permissions for flow logs
        # (delivery.logs.amazonaws.com with aws:SourceAccount and aws:SourceArn).
        Sid       = "AWSLogDeliveryAclCheck"
        Effect    = "Allow"
        Principal = { Service = "delivery.logs.amazonaws.com" }
        Action    = ["s3:GetBucketAcl", "s3:ListBucket"]
        Resource  = local.logs_bucket_arn
        Condition = {
          StringEquals = {
            "aws:SourceAccount" = var.account_id
          }
          ArnLike = {
            "aws:SourceArn" = local.logs_service_arn
          }
        }
      },
      {
        Sid       = "AWSLogDeliveryWrite"
        Effect    = "Allow"
        Principal = { Service = "delivery.logs.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${local.logs_bucket_arn}/AWSLogs/${var.account_id}/*"
        Condition = {
          StringEquals = {
            "s3:x-amz-acl"      = "bucket-owner-full-control"
            "aws:SourceAccount" = var.account_id
          }
          ArnLike = {
            "aws:SourceArn" = local.logs_service_arn
          }
        }
      },
      {
        # AWS Config Developer Guide - Permissions for the Amazon S3 Bucket for the AWS Config
        # Delivery Channel (service-linked role delivery uses the config.amazonaws.com service
        # principal, restricted by aws:SourceAccount).
        Sid       = "AWSConfigBucketPermissionsCheck"
        Effect    = "Allow"
        Principal = { Service = "config.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = local.logs_bucket_arn
        Condition = {
          StringEquals = {
            "aws:SourceAccount" = var.account_id
          }
        }
      },
      {
        Sid       = "AWSConfigBucketExistenceCheck"
        Effect    = "Allow"
        Principal = { Service = "config.amazonaws.com" }
        Action    = "s3:ListBucket"
        Resource  = local.logs_bucket_arn
        Condition = {
          StringEquals = {
            "aws:SourceAccount" = var.account_id
          }
        }
      },
      {
        Sid       = "AWSConfigBucketDelivery"
        Effect    = "Allow"
        Principal = { Service = "config.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${local.logs_bucket_arn}/${local.config_s3_key_prefix}/AWSLogs/${var.account_id}/Config/*"
        Condition = {
          StringEquals = {
            "s3:x-amz-acl"      = "bucket-owner-full-control"
            "aws:SourceAccount" = var.account_id
          }
        }
      },
    ]
  })
}

resource "aws_s3_bucket" "logs" {
  #checkov:skip=CKV_AWS_18:Dedicated logs bucket; S3 access logging would need a second bucket with recursive delivery, outside block 4a scope.
  #checkov:skip=CKV_AWS_144:Single-account, single-region (us-east-1) architecture; cross-region replication is not part of block 4a.
  #checkov:skip=CKV2_AWS_62:Logs bucket receives CloudTrail and Flow Logs delivery; S3 event notifications are not part of block 4a scope.
  bucket              = local.logs_bucket_name
  object_lock_enabled = true
  force_destroy       = false
  tags                = merge(local.common_tags, { Name = local.logs_bucket_name })
}

resource "aws_s3_bucket_versioning" "logs" {
  bucket = aws_s3_bucket.logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "logs" {
  bucket = aws_s3_bucket.logs.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.s3.arn
    }
    # Bucket Keys are disabled on purpose: AWS documents that with SSE-KMS and a Bucket Key the
    # vended log delivery key policy stops working as expected for all requests.
    bucket_key_enabled = false
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id

  rule {
    id     = "glacier-after-180-days"
    status = "Enabled"

    filter {}

    transition {
      days          = 180
      storage_class = "GLACIER"
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  depends_on = [aws_s3_bucket_versioning.logs]
}

resource "aws_s3_bucket_object_lock_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id

  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = var.object_lock_retention_days
    }
  }

  depends_on = [aws_s3_bucket_versioning.logs]
}

resource "aws_s3_bucket_policy" "logs" {
  bucket = aws_s3_bucket.logs.id
  policy = local.logs_bucket_policy

  depends_on = [aws_s3_bucket_public_access_block.logs]
}

locals {
  # Dedicated forensic evidence bucket policy: deny non-TLS transport (S3 HTTPS-only example) and
  # deny version deletion and delete markers. s3:DeleteObject is required for a simple DELETE (which
  # creates a delete marker) and s3:DeleteObjectVersion for deleting a specific version or delete
  # marker (Amazon S3 User Guide - Working with delete markers and Using actions with S3).
  forensic_bucket_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyForensicInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource = [
          local.forensic_bucket_arn,
          "${local.forensic_bucket_arn}/*",
        ]
        Condition = {
          Bool = {
            "aws:SecureTransport" = "false"
          }
        }
      },
      {
        Sid       = "DenyForensicVersionDeletion"
        Effect    = "Deny"
        Principal = "*"
        Action = [
          "s3:DeleteObject",
          "s3:DeleteObjectVersion",
        ]
        Resource = [
          local.forensic_bucket_arn,
          "${local.forensic_bucket_arn}/*",
        ]
      },
    ]
  })
}

# Dedicated forensic evidence bucket (A3): Object Lock COMPLIANCE with a configurable operational
# default retention (not a legal period), versioning, SSE-KMS with the S3 CMK, Block Public Access,
# TLS-only and no-version-deletion bucket policy, and lifecycle that only transitions to GLACIER
# and aborts incomplete multipart uploads after 7 days (no expiration or noncurrent-version
# expiration, so completed/locked versions are never deleted). Sources: S3 Object Lock
# (https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock.html and
# object-lock-managing.html, maximum 100 years/36500 days) and S3 HTTPS-only bucket policy example.
resource "aws_s3_bucket" "forensic" {
  #checkov:skip=CKV_AWS_18:Dedicated forensic bucket; S3 access logging requires a separate target bucket and is outside this correction scope.
  #checkov:skip=CKV_AWS_144:Single-account, single-region (us-east-1) architecture; cross-region replication is not part of the forensic bucket scope.
  #checkov:skip=CKV2_AWS_62:Forensic evidence bucket receives manual/snapshot copies; S3 event notifications are not part of this scope.
  bucket              = local.forensic_bucket_name
  object_lock_enabled = true
  force_destroy       = false
  tags                = merge(local.common_tags, { Name = local.forensic_bucket_name })
}

resource "aws_s3_bucket_versioning" "forensic" {
  bucket = aws_s3_bucket.forensic.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_public_access_block" "forensic" {
  bucket                  = aws_s3_bucket.forensic.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "forensic" {
  bucket = aws_s3_bucket.forensic.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "forensic" {
  bucket = aws_s3_bucket.forensic.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.s3.arn
    }
    bucket_key_enabled = false
  }
}

# Transition plus abort of incomplete multipart uploads (no expiration or noncurrent-version
# expiration). Aborting incomplete multipart uploads is compatible with Object Lock and does not
# delete completed or locked object versions; Object Lock COMPLIANCE enforces retention and
# storage-class transitions preserve Object Lock (AWS Object Lock considerations,
# object-lock-managing.html).
resource "aws_s3_bucket_lifecycle_configuration" "forensic" {
  bucket = aws_s3_bucket.forensic.id

  rule {
    id     = "glacier-after-180-days"
    status = "Enabled"

    filter {}

    transition {
      days          = 180
      storage_class = "GLACIER"
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  depends_on = [aws_s3_bucket_versioning.forensic]
}

resource "aws_s3_bucket_object_lock_configuration" "forensic" {
  bucket = aws_s3_bucket.forensic.id

  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = var.forensic_bucket_retention_days
    }
  }

  depends_on = [aws_s3_bucket_versioning.forensic]
}

resource "aws_s3_bucket_policy" "forensic" {
  bucket = aws_s3_bucket.forensic.id
  policy = local.forensic_bucket_policy

  depends_on = [aws_s3_bucket_public_access_block.forensic]
}
