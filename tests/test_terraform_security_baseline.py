from pathlib import Path


def test_terraform_security_fixture_has_public_access_block_and_encryption():
    terraform = Path("terraform/security-baseline/main.tf").read_text(encoding="utf-8")
    normalized = " ".join(terraform.split())
    assert "aws_s3_bucket_public_access_block" in normalized
    assert "block_public_policy = true" in normalized
    assert "restrict_public_buckets = true" in normalized
    assert "aws_s3_bucket_server_side_encryption_configuration" in normalized
    assert 'sse_algorithm = "AES256"' in normalized
