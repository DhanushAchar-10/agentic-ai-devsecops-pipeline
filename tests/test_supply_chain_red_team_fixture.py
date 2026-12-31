"""Tests documenting the offline, synthetic supply-chain rejection scenario."""


def test_synthetic_untrusted_dependency_fixture_is_documented():
    from pathlib import Path

    doc = Path("docs/security/supply-chain-red-team-exercise.md").read_text(encoding="utf-8")
    assert "benign, offline policy-validation exercise" in doc
    assert "does not compromise a real dependency" in doc
    assert "policy simulation" in doc
