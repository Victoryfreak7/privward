terraform {
  required_version = ">= 1.9.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.80"
    }
  }

  # Before deploying staging or production, migrate state off local disk to an
  # encrypted, versioned S3 bucket with native lockfile support (Terraform 1.10+)
  # or a DynamoDB lock table:
  #
  # backend "s3" {
  #   bucket       = "privward-tfstate-<account-id>-ap-south-1"
  #   key          = "control-plane/terraform.tfstate"
  #   region       = "ap-south-1"
  #   encrypt      = true
  #   use_lockfile = true
  # }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = local.common_tags
  }
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
