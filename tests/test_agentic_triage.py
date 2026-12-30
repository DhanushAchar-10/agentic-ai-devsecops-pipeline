import pytest

from scripts.agentic_triage import render_markdown, triage_finding, triage_report


def test_critical_with_fix_is_prioritized_for_urgent_remediation():
    item = triage_finding({
        "VulnerabilityID": "CVE-TEST-1",
        "PkgName": "demo",
        "InstalledVersion": "1.0",
        "FixedVersion": "1.2",
        "Severity": "CRITICAL",
    })
    assert item["risk_score"] == 100
    assert item["category"] == "urgent-remediation"
    assert "1.2" in item["recommended_action"]
    assert item["review_required"] is True
    assert item["false_positive_status"] == "not_assessed"


def test_unknown_severity_is_sent_for_investigation():
    item = triage_finding({"VulnerabilityID": "TEST-2", "Severity": "unexpected"})
    assert item["severity"] == "UNKNOWN"
    assert item["category"] == "investigate"


def test_report_is_sorted_and_never_auto_dismisses():
    report = {
        "ArtifactName": "demo-image",
        "Results": [
            {"Target": "layer-a", "Vulnerabilities": [
                {"VulnerabilityID": "LOW-1", "Severity": "LOW"},
                {"VulnerabilityID": "HIGH-1", "Severity": "HIGH"},
            ]}
        ],
    }
    result = triage_report(report)
    assert [x["id"] for x in result["findings"]] == ["HIGH-1", "LOW-1"]
    assert result["auto_dismissed"] == 0
    assert result["human_review_required"] == 2
    assert all(x["review_required"] for x in result["findings"])


def test_empty_report_and_markdown():
    result = triage_report({"ArtifactName": "clean", "Results": []})
    markdown = render_markdown(result)
    assert result["total_findings"] == 0
    assert "No vulnerability findings" in markdown


def test_malformed_report_fails_closed():
    with pytest.raises(ValueError, match="Results array"):
        triage_report({"ArtifactName": "bad"})


def test_malformed_vulnerability_fails_closed():
    with pytest.raises(ValueError, match="malformed vulnerability"):
        triage_report({"Results": [{"Vulnerabilities": ["bad"]}]})
