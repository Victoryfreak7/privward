# Customer-managed KMS key encrypting logs, S3, RDS, ECR, and Secrets Manager.
data "aws_iam_policy_document" "kms_platform" {
  # checkov:skip=CKV_AWS_109:AWS KMS key policy resource '*' refers strictly to this single KMS key; root delegation enables IAM policies.
  # checkov:skip=CKV_AWS_111:AWS KMS key policy resource '*' refers strictly to this single KMS key; CloudWatch Logs grant is scoped via ArnLike EncryptionContext.
  # checkov:skip=CKV_AWS_356:AWS KMS key policies require Resource '*' because the policy is attached directly to the key.
  statement {
    sid    = "EnableRootAccountPermissions"
    effect = "Allow"

    principals {
      type        = "AWS"
      identifiers = ["arn:${local.partition}:iam::${local.account_id}:root"]
    }

    actions   = ["kms:*"]
    resources = ["*"]
  }

  statement {
    sid    = "AllowCloudWatchLogsEncryption"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["logs.${var.aws_region}.amazonaws.com"]
    }

    actions = [
      "kms:Encrypt",
      "kms:Decrypt",
      "kms:ReEncrypt*",
      "kms:GenerateDataKey*",
      "kms:DescribeKey",
    ]
    resources = ["*"]

    condition {
      test     = "ArnLike"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = ["arn:${local.partition}:logs:${var.aws_region}:${local.account_id}:log-group:*"]
    }
  }
}

resource "aws_kms_key" "platform" {
  description             = "PrivWard ${var.environment} platform encryption key"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  policy                  = data.aws_iam_policy_document.kms_platform.json
}

resource "aws_kms_alias" "platform" {
  name          = "alias/${local.name_prefix}-platform"
  target_key_id = aws_kms_key.platform.key_id
}

# Access logs bucket for S3 reports and ALB access logging.
resource "aws_s3_bucket" "access_logs" {
  # checkov:skip=CKV_AWS_18:This IS the dedicated server access logs bucket.
  # checkov:skip=CKV_AWS_144:Single-region ap-south-1 residency by design; CRR evaluated before enterprise SLA.
  # checkov:skip=CKV_AWS_145:AWS S3 server access log delivery does not support SSE-KMS destination buckets; SSE-S3 (AES256) is required.
  # checkov:skip=CKV2_AWS_62:No event notification consumer provisioned yet in MVP control plane.
  bucket = "${local.name_prefix}-access-logs-${local.account_id}"
}

resource "aws_s3_bucket_public_access_block" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id

  rule {
    id     = "expire-access-logs"
    status = "Enabled"

    expiration {
      days = var.log_retention_days
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

data "aws_iam_policy_document" "access_logs_policy" {
  statement {
    sid    = "DenyInsecureTransport"
    effect = "Deny"

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    actions   = ["s3:*"]
    resources = [aws_s3_bucket.access_logs.arn, "${aws_s3_bucket.access_logs.arn}/*"]

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }

  statement {
    sid    = "AllowS3ServerAccessLogsDelivery"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["logging.s3.amazonaws.com"]
    }

    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.access_logs.arn}/s3-reports/*"]

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }

  statement {
    sid    = "AllowALBAccessLogsDelivery"
    effect = "Allow"

    principals {
      type        = "Service"
      identifiers = ["logdelivery.elasticloadbalancing.amazonaws.com"]
    }

    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.access_logs.arn}/alb/AWSLogs/${local.account_id}/*"]

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_s3_bucket_policy" "access_logs" {
  bucket = aws_s3_bucket.access_logs.id
  policy = data.aws_iam_policy_document.access_logs_policy.json

  depends_on = [aws_s3_bucket_public_access_block.access_logs]
}

# Private S3 bucket storing approved JSON/SARIF/Markdown scan artifacts (never raw customer repos).
resource "aws_s3_bucket" "reports" {
  # checkov:skip=CKV_AWS_144:Single-region ap-south-1 residency by design; CRR evaluated before enterprise SLA.
  # checkov:skip=CKV2_AWS_62:No event notification consumer provisioned yet in MVP control plane.
  bucket = "${local.name_prefix}-reports-${local.account_id}"
}

resource "aws_s3_bucket_public_access_block" "reports" {
  bucket = aws_s3_bucket.reports.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "reports" {
  bucket = aws_s3_bucket.reports.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "reports" {
  bucket = aws_s3_bucket.reports.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "reports" {
  bucket = aws_s3_bucket.reports.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.platform.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_logging" "reports" {
  bucket        = aws_s3_bucket.reports.id
  target_bucket = aws_s3_bucket.access_logs.id
  target_prefix = "s3-reports/"
}

resource "aws_s3_bucket_lifecycle_configuration" "reports" {
  bucket = aws_s3_bucket.reports.id

  rule {
    id     = "expire-old-reports"
    status = "Enabled"

    expiration {
      days = var.artifact_retention_days
    }

    noncurrent_version_expiration {
      noncurrent_days = 30
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

data "aws_iam_policy_document" "reports_policy" {
  statement {
    sid    = "DenyInsecureTransport"
    effect = "Deny"

    principals {
      type        = "*"
      identifiers = ["*"]
    }

    actions   = ["s3:*"]
    resources = [aws_s3_bucket.reports.arn, "${aws_s3_bucket.reports.arn}/*"]

    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "reports" {
  bucket = aws_s3_bucket.reports.id
  policy = data.aws_iam_policy_document.reports_policy.json

  depends_on = [aws_s3_bucket_public_access_block.reports]
}

# Secrets Manager containers ONLY — populate secret values out-of-band so
# plaintext credentials never enter Terraform variables or state files.
resource "aws_secretsmanager_secret" "database_url" {
  # checkov:skip=CKV2_AWS_57:App-scoped DB credential rotation Lambda is deferred until hosted launch.
  name                    = "${local.name_prefix}/api/database-url"
  description             = "SQLAlchemy postgresql+psycopg:// connection string using a least-privilege app role."
  kms_key_id              = aws_kms_key.platform.arn
  recovery_window_in_days = local.is_production ? 30 : 7
}

resource "aws_secretsmanager_secret" "github_webhook_secret" {
  # checkov:skip=CKV2_AWS_57:Webhook HMAC secret must stay synchronized with GitHub App settings; rotate manually/via procedure.
  name                    = "${local.name_prefix}/api/github-webhook-secret"
  description             = "HMAC-SHA256 webhook secret matching the hosted PrivWard GitHub App."
  kms_key_id              = aws_kms_key.platform.arn
  recovery_window_in_days = local.is_production ? 30 : 7
}
