mock_provider "aws" {}

variables {
  aws_region                 = "us-east-1"
  account_id                 = "111122223333"
  name_prefix                = "fleetsec-staging"
  az_ids                     = ["use1-az1", "use1-az4"]
  object_lock_retention_days = 365
  flow_log_retention_days    = 365
  hosted_zone_id             = "Z0123456789ABCDEFGHIJ"
  viewer_domain_name         = "app.fleetsec.example.test"
  origin_domain_name         = "origin.fleetsec.example.test"
  cloudfront_prefix_list_id  = "pl-0a1b2c3d4e5f67890"
  security_alert_email       = "security-alerts@example.com"
}

run "accepts_seventeen_guardduty_regions_in_any_order" {
  command = plan

  variables {
    guardduty_regions = [
      "us-west-2",
      "us-west-1",
      "us-east-2",
      "us-east-1",
      "sa-east-1",
      "eu-west-3",
      "eu-west-2",
      "eu-west-1",
      "eu-north-1",
      "eu-central-1",
      "ca-central-1",
      "ap-southeast-2",
      "ap-southeast-1",
      "ap-south-1",
      "ap-northeast-3",
      "ap-northeast-2",
      "ap-northeast-1",
    ]
  }
}

run "rejects_single_guardduty_region" {
  command = plan

  variables {
    guardduty_regions = ["us-east-1"]
  }

  expect_failures = [var.guardduty_regions]
}

run "rejects_sixteen_guardduty_regions" {
  command = plan

  variables {
    guardduty_regions = [
      "ap-northeast-1",
      "ap-northeast-2",
      "ap-northeast-3",
      "ap-south-1",
      "ap-southeast-1",
      "ap-southeast-2",
      "ca-central-1",
      "eu-central-1",
      "eu-north-1",
      "eu-west-1",
      "eu-west-2",
      "eu-west-3",
      "sa-east-1",
      "us-east-1",
      "us-east-2",
      "us-west-1",
    ]
  }

  expect_failures = [var.guardduty_regions]
}

run "rejects_duplicate_guardduty_regions" {
  command = plan

  variables {
    guardduty_regions = [
      "ap-northeast-1",
      "ap-northeast-2",
      "ap-northeast-3",
      "ap-south-1",
      "ap-southeast-1",
      "ap-southeast-2",
      "ca-central-1",
      "eu-central-1",
      "eu-north-1",
      "eu-west-1",
      "eu-west-2",
      "eu-west-3",
      "sa-east-1",
      "us-east-1",
      "us-east-2",
      "us-west-1",
      "us-east-1",
    ]
  }

  expect_failures = [var.guardduty_regions]
}

run "rejects_unauthorized_guardduty_region" {
  command = plan

  variables {
    guardduty_regions = [
      "ap-northeast-1",
      "ap-northeast-2",
      "ap-northeast-3",
      "ap-south-1",
      "ap-southeast-1",
      "ap-southeast-2",
      "ca-central-1",
      "eu-central-1",
      "eu-north-1",
      "eu-west-1",
      "eu-west-2",
      "eu-west-3",
      "sa-east-1",
      "us-east-1",
      "us-east-2",
      "us-west-1",
      "af-south-1",
    ]
  }

  expect_failures = [var.guardduty_regions]
}
