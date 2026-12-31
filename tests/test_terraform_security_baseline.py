from pathlib import Path


def test_terraform_security_fixture_has_public_access_block_and_encryption():
    terraform = Path("terraform/security-baseline/main.tf").read_text(encoding="utf-8")
    assert "aws_s3_bucket_public_access_block" in terraform
    assert "block_public_policy       = true" in terraform
    assert "restrict_public_buckets = true" in terraform
    assert "aws_s3_bucket_server_side_encryption_configuration" in terraform
    assert 'sse_algorithm = "AES256"' in terraform
