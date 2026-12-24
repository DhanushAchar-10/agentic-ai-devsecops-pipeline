import json
import pytest

from scripts.ai_security_analyst import (
    load_security_report,
    extract_trivy_findings,
    prioritize_findings,
    analyze_trivy_report,
    generate_security_summary,
    generate_ai_analysis,
    save_security_summary,
)

def test_load_security_report(tmp_path):
    report_file = tmp_path / "report.json"
    report_file.write_text(
        json.dumps({"ArtifactName": "test-image"}),
        encoding="utf-8"
    )

    report = load_security_report(report_file)

    assert report["ArtifactName"] == "test-image"


def test_load_missing_report():
    with pytest.raises(FileNotFoundError):
        load_security_report("missing-report.json")


def test_extract_trivy_findings():
    report = {
        "Results": [{
            "Target": "test-image",
            "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2026-0001",
                "PkgName": "test-package",
                "InstalledVersion": "1.0",
                "FixedVersion": "1.1",
                "Severity": "HIGH"
            }]
        }]
    }

    findings = extract_trivy_findings(report)

    assert len(findings) == 1
    assert findings[0]["severity"] == "HIGH"
    assert findings[0]["package"] == "test-package"


def test_prioritize_findings():
    findings = [
        {"severity": "LOW"},
        {"severity": "CRITICAL"},
        {"severity": "HIGH"},
    ]

    prioritized = prioritize_findings(findings)

    assert [item["severity"] for item in prioritized] == [
        "CRITICAL", "HIGH", "LOW"
    ]


def test_generate_security_summary():
    analysis = {
        "artifact": "test-image",
        "total_findings": 0,
        "findings": []
    }

    summary = generate_security_summary(analysis)

    assert "AI SECURITY ANALYSIS REPORT" in summary
    assert "test-image" in summary
    assert "No vulnerabilities found" in summary

def test_load_invalid_json(tmp_path):
    report_file = tmp_path / "invalid.json"
    report_file.write_text(
        "{invalid json}",
        encoding="utf-8"
    )

    with pytest.raises(ValueError, match="Invalid JSON report"):
        load_security_report(report_file)

def test_analyze_empty_trivy_report(tmp_path):
    report_file = tmp_path / "empty-report.json"

    report_file.write_text(
        json.dumps({
            "ArtifactName": "test-image",
            "Results": []
        }),
        encoding="utf-8"
    )

    analysis = analyze_trivy_report(report_file)

    assert analysis["artifact"] == "test-image"
    assert analysis["total_findings"] == 0
    assert analysis["findings"] == []

def test_generate_ai_analysis_with_no_findings():
    result = generate_ai_analysis([])

    assert result == (
        "No vulnerabilities were found in the supplied report."
    )

def test_security_summary_includes_vulnerability_details():
    analysis = {
        "artifact": "test-image",
        "total_findings": 2,
        "findings": [
            {
                "severity": "CRITICAL",
                "id": "CVE-2026-0001",
                "package": "package-a",
                "priority": 1
            },
            {
                "severity": "HIGH",
                "id": "CVE-2026-0002",
                "package": "package-b",
                "priority": 2
            }
        ]
    }

    summary = generate_security_summary(analysis)

    assert "CRITICAL" in summary
    assert "HIGH" in summary
    assert "CVE-2026-0001" in summary
    assert "package-a" in summary

def test_save_security_summary(tmp_path):
    output_file = tmp_path / "reports" / "summary.txt"

    save_security_summary(
        "AI SECURITY ANALYSIS REPORT",
        output_file
    )

    assert output_file.exists()
    assert output_file.read_text(
        encoding="utf-8"
    ) == "AI SECURITY ANALYSIS REPORT"

def test_generate_ai_analysis_with_mocked_response(monkeypatch):
    from scripts import ai_engine

    test_findings = [
        {
            "severity": "HIGH",
            "id": "CVE-2026-0001",
            "package": "test-package",
            "priority": 2
        }
    ]

    def mock_explain_security_findings(findings):
        assert findings == test_findings
        return "Mock AI explanation: update the affected package."

    monkeypatch.setattr(
        ai_engine,
        "explain_security_findings",
        mock_explain_security_findings
    )

    result = generate_ai_analysis(test_findings)

    assert "Mock AI explanation" in result

def test_ai_engine_handles_mocked_response(monkeypatch):
    from scripts import ai_engine

    class MockResponse:
        output_text = "Update the affected package to a secure version."

    class MockResponses:
        def create(self, **kwargs):
            assert kwargs["model"] == "gpt-4.1-mini"
            assert "HIGH" in kwargs["input"]
            return MockResponse()

    class MockClient:
        responses = MockResponses()

    monkeypatch.setattr(
        ai_engine,
        "create_ai_client",
        lambda: MockClient()
    )

    result = ai_engine.explain_security_findings([
        {"severity": "HIGH", "package": "test-package"}
    ])

    assert "secure version" in result


def test_create_ai_client_with_configured_key(monkeypatch):
    from scripts import ai_engine

    monkeypatch.setattr(
        ai_engine,
        "load_dotenv",
        lambda: None
    )

    monkeypatch.setenv("OPENAI_API_KEY", "test-key")

    class MockOpenAI:
        def __init__(self, api_key):
            assert api_key == "test-key"

    monkeypatch.setattr(ai_engine, "OpenAI", MockOpenAI)

    client = ai_engine.create_ai_client()

    assert isinstance(client, MockOpenAI)

def test_create_ai_client_without_key(monkeypatch):
    from scripts import ai_engine

    monkeypatch.setattr(
        ai_engine,
        "load_dotenv",
        lambda: None
    )

    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    with pytest.raises(
        ValueError,
        match="OPENAI_API_KEY is not configured"
    ):
        ai_engine.create_ai_client()

def test_explain_security_findings_with_no_findings():
    from scripts.ai_engine import explain_security_findings

    result = explain_security_findings([])

    assert result == (
        "No vulnerabilities were found in the supplied report."
    )

def test_security_summary_counts_severities():
    analysis = {
        "artifact": "test-image",
        "total_findings": 4,
        "findings": [
            {
                "severity": "CRITICAL",
                "id": "TEST-001",
                "package": "package-a",
                "priority": 1
            },
            {
                "severity": "HIGH",
                "id": "TEST-002",
                "package": "package-b",
                "priority": 2
            },
            {
                "severity": "HIGH",
                "id": "TEST-003",
                "package": "package-c",
                "priority": 2
            },
            {
                "severity": "LOW",
                "id": "TEST-004",
                "package": "package-d",
                "priority": 4
            }
        ]
    }

    summary = generate_security_summary(analysis)

    assert "CRITICAL: 1" in summary
    assert "HIGH:     2" in summary
    assert "MEDIUM:   0" in summary
    assert "LOW:      1" in summary
    assert "HIGH/CRITICAL findings: 3" in summary

def test_security_summary_recommends_fixed_version():
    analysis = {
        "artifact": "test-image",
        "total_findings": 1,
        "findings": [
            {
                "severity": "CRITICAL",
                "id": "TEST-FIXED-001",
                "target": "test-image",
                "package": "package-a",
                "installed_version": "1.0",
                "fixed_version": "1.2",
                "priority": 1
            }
        ]
    }

    summary = generate_security_summary(analysis)

    assert "Installed version: 1.0" in summary
    assert "Fixed version: 1.2" in summary
    assert "Upgrade to a fixed version (1.2)" in summary


def test_security_summary_handles_unavailable_fixed_version():
    analysis = {
        "artifact": "test-image",
        "total_findings": 1,
        "findings": [
            {
                "severity": "HIGH",
                "id": "TEST-UNFIXED-001",
                "target": "test-image",
                "package": "package-b",
                "installed_version": "2.0",
                "fixed_version": "Not available",
                "priority": 2
            }
        ]
    }

    summary = generate_security_summary(analysis)

    assert "Installed version: 2.0" in summary
    assert "Fixed version: Not available" in summary
    assert "Review the vendor security advisory" in summary
