locals {
  name_prefix = "privward-${var.environment}"
  azs         = var.availability_zones
  account_id  = data.aws_caller_identity.current.account_id
  partition   = data.aws_partition.current.partition

  is_production = var.environment == "production"

  common_tags = {
    Project       = "PrivWard"
    Environment   = var.environment
    ManagedBy     = "terraform"
    DataResidency = var.aws_region
  }
}
