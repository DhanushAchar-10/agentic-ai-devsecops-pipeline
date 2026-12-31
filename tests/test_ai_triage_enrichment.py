import pytest

from scripts.ai_triage_enrichment import enrich_findings


def test_empty_findings_do_not_require_api_call():
    result = enrich_findings({"findings": []}, "test-key")
    assert result["findings"] == []
    assert result["auto_dismissed"] == 0


def test_missing_api_key_fails_closed():
    with pytest.raises(ValueError, match="API key"):
        enrich_findings({"findings": []}, "")


def test_malformed_triage_input_fails_closed():
    with pytest.raises(ValueError, match="findings array"):
        enrich_findings({}, "test-key")
