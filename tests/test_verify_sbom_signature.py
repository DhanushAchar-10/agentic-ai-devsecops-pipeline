from pathlib import Path

import pytest

from scripts.verify_sbom_signature import verify


def test_verification_requires_cosign(monkeypatch, tmp_path: Path):
    sbom = tmp_path / "sbom.json"
    bundle = tmp_path / "bundle.json"
    sbom.write_text("{}", encoding="utf-8")
    bundle.write_text("{}", encoding="utf-8")
    monkeypatch.setattr("scripts.verify_sbom_signature.shutil.which", lambda _: None)
    with pytest.raises(RuntimeError, match="Cosign is not installed"):
        verify(sbom, bundle, "identity", "issuer")


def test_verification_requires_both_files(monkeypatch, tmp_path: Path):
    monkeypatch.setattr("scripts.verify_sbom_signature.shutil.which", lambda _: "/usr/bin/cosign")
    with pytest.raises(FileNotFoundError):
        verify(tmp_path / "missing", tmp_path / "bundle", "identity", "issuer")
