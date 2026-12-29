# Hardened Terraform reference fixture for Milestone 1.4 (PW004 / Checkov).

resource "aws_kms_key" "kyc_key" {
  description             = "KMS key for customer KYC documents"
  enable_key_rotation     = true
  deletion_window_in_days = 30
}

resource "aws_s3_bucket" "customer_kyc_docs" {
  bucket = "privward-fixture-secure-kyc"
}

resource "aws_s3_bucket_public_access_block" "customer_kyc_docs" {
  bucket                  = aws_s3_bucket.customer_kyc_docs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "customer_kyc_docs" {
  bucket = aws_s3_bucket.customer_kyc_docs.id

  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = aws_kms_key.kyc_key.arn
      sse_algorithm     = "aws:kms"
    }
  }
}

resource "aws_s3_bucket_versioning" "customer_kyc_docs" {
  bucket = aws_s3_bucket.customer_kyc_docs.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_iam_policy" "scoped_reader" {
  name = "privward-fixture-scoped-s3-read"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:GetObject"]
        Resource = ["${aws_s3_bucket.customer_kyc_docs.arn}/kyc/*"]
      }
    ]
  })
}
