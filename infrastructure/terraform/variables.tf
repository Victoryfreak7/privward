variable "aws_region" {
  description = "AWS region for deployment. Defaults to ap-south-1 (Mumbai) for Indian data residency."
  type        = string
  default     = "ap-south-1"
}

variable "availability_zones" {
  description = "Pinned pair of Availability Zones (avoids silent subnet drift when AWS adds AZs; CKV_AWS_394)."
  type        = list(string)
  default     = ["ap-south-1a", "ap-south-1b"]

  validation {
    condition     = length(var.availability_zones) == 2
    error_message = "Exactly 2 availability zones must be specified for subnets and ALB."
  }
}

variable "environment" {
  description = "Deployment environment name (staging or production)."
  type        = string
  default     = "staging"

  validation {
    condition     = contains(["staging", "production"], var.environment)
    error_message = "environment must be either 'staging' or 'production'."
  }
}

variable "vpc_cidr" {
  description = "CIDR block for the PrivWard VPC."
  type        = string
  default     = "10.20.0.0/16"
}

variable "enable_nat_gateway" {
  description = "Provision a NAT Gateway for private ECS egress (adds ~$32+/mo in ap-south-1). Set false only if all outbound needs use VPC endpoints."
  type        = bool
  default     = true
}

variable "budget_limit_usd" {
  description = "Monthly AWS Budgets cost ceiling (USD) before alerts fire."
  type        = number
  default     = 100

  validation {
    condition     = var.budget_limit_usd > 0
    error_message = "budget_limit_usd must be positive."
  }
}

variable "budget_alert_email" {
  description = "Non-personal role mailbox receiving AWS Budgets threshold alerts."
  type        = string

  validation {
    condition     = can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.budget_alert_email))
    error_message = "budget_alert_email must be a valid email address."
  }
}

variable "container_image_tag" {
  description = "Immutable image tag pushed to the privward API ECR repository."
  type        = string

  validation {
    condition     = length(trimspace(var.container_image_tag)) > 0 && var.container_image_tag != "latest"
    error_message = "container_image_tag must be a non-empty immutable tag (not 'latest')."
  }
}

variable "acm_certificate_arn" {
  description = "ARN of an ACM TLS certificate in ap-south-1 for the ALB HTTPS listener."
  type        = string

  validation {
    condition     = startswith(var.acm_certificate_arn, "arn:aws:acm:")
    error_message = "acm_certificate_arn must be a valid AWS ACM certificate ARN."
  }
}

variable "cors_origins" {
  description = "Comma-separated HTTPS origin allowlist passed to PRIVWARD_CORS_ORIGINS."
  type        = string

  validation {
    condition     = !strcontains(var.cors_origins, "*") && length(trimspace(var.cors_origins)) > 0
    error_message = "cors_origins must contain explicit HTTPS origins with no wildcards."
  }
}

variable "api_cpu" {
  description = "Fargate task CPU units (512 = 0.5 vCPU)."
  type        = number
  default     = 512
}

variable "api_memory" {
  description = "Fargate task memory in MiB."
  type        = number
  default     = 1024
}

variable "api_desired_count" {
  description = "Number of running API Fargate tasks."
  type        = number
  default     = 1

  validation {
    condition     = var.api_desired_count >= 1
    error_message = "api_desired_count must be at least 1."
  }
}

variable "db_instance_class" {
  description = "RDS PostgreSQL instance class."
  type        = string
  default     = "db.t4g.micro"
}

variable "db_allocated_storage_gb" {
  description = "Initial encrypted gp3 storage size for RDS PostgreSQL (GiB)."
  type        = number
  default     = 20
}

variable "db_max_allocated_storage_gb" {
  description = "Maximum autoscaled gp3 storage for RDS PostgreSQL (GiB)."
  type        = number
  default     = 100
}

variable "db_name" {
  description = "Initial PostgreSQL database name."
  type        = string
  default     = "privward"
}

variable "db_master_username" {
  description = "RDS master username (password is auto-managed in AWS Secrets Manager)."
  type        = string
  default     = "privward_admin"
}

variable "enable_deletion_protection" {
  description = "Protect ALB and RDS against accidental deletion. Always set true in production."
  type        = bool
  default     = true
}

variable "log_retention_days" {
  description = "CloudWatch log retention in days (365 mirrors DPDP Rule 6(1)(e) 1-year baseline)."
  type        = number
  default     = 365

  validation {
    condition     = var.log_retention_days >= 365
    error_message = "log_retention_days must be at least 365 days."
  }
}

variable "artifact_retention_days" {
  description = "Days before non-archived scan reports expire from S3."
  type        = number
  default     = 365
}
