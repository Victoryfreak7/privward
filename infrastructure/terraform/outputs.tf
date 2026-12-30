output "vpc_id" {
  description = "ID of the PrivWard VPC."
  value       = aws_vpc.main.id
}

output "alb_dns_name" {
  description = "Public DNS name of the Application Load Balancer (point custom domain here)."
  value       = aws_lb.api.dns_name
}

output "ecr_repository_url" {
  description = "ECR repository URL for pushing immutable apps/api Docker images."
  value       = aws_ecr_repository.api.repository_url
}

output "ecs_cluster_name" {
  description = "ECS Fargate cluster name."
  value       = aws_ecs_cluster.main.name
}

output "ecs_service_name" {
  description = "ECS Fargate API service name."
  value       = aws_ecs_service.api.name
}

output "rds_endpoint" {
  description = "Private RDS PostgreSQL endpoint (accessible only from private app subnets)."
  value       = aws_db_instance.postgres.endpoint
  sensitive   = true
}

output "rds_master_user_secret_arn" {
  description = "Secrets Manager ARN managed automatically by RDS for the master password."
  value       = aws_db_instance.postgres.master_user_secret[0].secret_arn
}

output "reports_bucket_name" {
  description = "Encrypted private S3 bucket for approved scan report artifacts."
  value       = aws_s3_bucket.reports.id
}

output "database_url_secret_arn" {
  description = "Secrets Manager ARN where the app-scoped DATABASE_URL value must be populated out-of-band."
  value       = aws_secretsmanager_secret.database_url.arn
}

output "github_webhook_secret_arn" {
  description = "Secrets Manager ARN where PRIVWARD_GITHUB_WEBHOOK_SECRET must be populated out-of-band."
  value       = aws_secretsmanager_secret.github_webhook_secret.arn
}

output "kms_key_arn" {
  description = "Customer-managed KMS key ARN encrypting logs, S3, RDS, ECR, and Secrets Manager."
  value       = aws_kms_key.platform.arn
}

output "cloudwatch_log_group_name" {
  description = "CloudWatch log group for the API ECS task."
  value       = aws_cloudwatch_log_group.api.name
}
