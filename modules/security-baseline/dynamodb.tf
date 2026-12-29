# Shared rate-limit store for the FleetSec API (DynamoDbRateLimitStore uses the partition
# key pk, the ttl attribute and conditional writes over GetItem, PutItem and DeleteItem).
resource "aws_dynamodb_table" "rate_limits" {
  name         = local.dynamodb_table_name
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "pk"

  attribute {
    name = "pk"
    type = "S"
  }

  deletion_protection_enabled = true

  point_in_time_recovery {
    enabled = true
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.dynamodb.arn
  }

  ttl {
    attribute_name = "ttl"
    enabled        = true
  }

  tags = merge(local.block4b_tags, { Name = local.dynamodb_table_name })
}
