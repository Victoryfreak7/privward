# Deliberately insecure Terraform fixture for Milestone 1.4 (PW004 / Checkov).

resource "aws_s3_bucket" "customer_kyc_docs" {
  bucket = "privward-fixture-insecure-kyc"
}

resource "aws_iam_policy" "overly_permissive" {
  name = "privward-fixture-wildcard-policy"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      }
    ]
  })
}
