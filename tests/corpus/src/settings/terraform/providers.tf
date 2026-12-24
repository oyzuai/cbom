terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "5.80.0" }
    tls = { source = "hashicorp/tls", version = "4.0.6" }
  }
}

provider "aws" {
  region                      = "us-east-1"
  access_key                  = "planted"
  secret_key                  = "planted"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}
