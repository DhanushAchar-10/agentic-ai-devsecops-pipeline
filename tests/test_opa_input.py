import pytest

from scripts.opa_input import build_input, trivy_counts


def test_counts_high_and_critical_findings():
    report = {
        "Results": [
            {
                "Vulnerabilities": [
                    {"VulnerabilityID": "CVE-1", "Severity": "HIGH"},
                    {"VulnerabilityID": "CVE-2", "Severity": "CRITICAL"},
                    {"VulnerabilityID": "CVE-3", "Severity": "LOW"},
                ]
            }
        ]
    }
    assert trivy_counts(report) == {"high": 1, "critical": 1}


def test_empty_results_are_zero_findings():
    assert trivy_counts({"Results": []}) == {"high": 0, "critical": 0}


def test_missing_results_fails_closed():
    with pytest.raises(ValueError, match="Results"):
        trivy_counts({})


def test_malformed_vulnerability_fails_closed():
    with pytest.raises(ValueError, match="Severity"):
        trivy_counts({"Results": [{"Vulnerabilities": [{"VulnerabilityID": "CVE-1"}]}]})


def test_policy_input_requires_valid_digest_and_verified_evidence():
    report = {"Results": []}
    digest = "sha256:" + "a" * 64
    result = build_input(report, digest, True, True)
    assert result["signature"]["verified"] is True
    assert result["provenance"]["verified"] is True
    assert result["vulnerabilities"] == {"high": 0, "critical": 0}

    with pytest.raises(ValueError, match="digest"):
        build_input(report, "not-a-digest", True, True)
    with pytest.raises(ValueError, match="verification"):
        build_input(report, digest, False, True)
