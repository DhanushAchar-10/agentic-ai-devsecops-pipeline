terraform {
  required_version = ">= 1.5.0"
}

variable "environment" {
  description = "Deployment environment label"
  type        = string
  default     = "security-validation"
}

resource "aws_s3_bucket" "audit_artifacts" {
  bucket = "devsecops-audit-artifacts-example"
  tags = {
    Environment = var.environment
    ManagedBy   = "terraform"
  }
}

resource "aws_s3_bucket_public_access_block" "audit_artifacts" {
  bucket                  = aws_s3_bucket.audit_artifacts.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audit_artifacts" {
  bucket = aws_s3_bucket.audit_artifacts.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}
