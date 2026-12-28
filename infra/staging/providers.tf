# Offline, account-less plan configuration for block 4a.
# The plan never contacts AWS: credentials validation, region validation, IMDS lookup and account ID
# resolution are all skipped, no backend or data source is used, and the CI job runs terraform plan
# inside a network namespace without connectivity. Dummy credentials for the offline plan are supplied
# through the job environment (AWS_ACCESS_KEY_ID=offline-plan / AWS_SECRET_ACCESS_KEY=offline-plan),
# never as real credentials and never stored in this file.
provider "aws" {
  region = "us-east-1"

  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_region_validation      = true
  skip_requesting_account_id  = true
}
