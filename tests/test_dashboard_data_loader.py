import json

from dashboard.data_loader import (
    load_grype_report, load_sbom_report, load_trivy_report,
    load_triage_report, load_checkov_report, load_zap_report,
    load_opa_decision, compare_report_identities,
)


def write_json(tmp_path, name, data):
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_grype_and_sbom_identity(tmp_path):
    grype = write_json(tmp_path, "grype.json", {
        "source": {"target": {"imageID": "img", "manifestDigest": "sha256:abc"}},
        "matches": [{"vulnerability": {"id": "CVE-2026-154739", "severity": "High"},
                     "artifact": {"name": "sqlite-libs"}}],
    })
    sbom = write_json(tmp_path, "sbom.json", {
        "metadata": {"component": {"bom-ref": "img", "version": "sha256:abc"}},
        "components": [{"name": "one"}],
    })
    g, s = load_grype_report(grype), load_sbom_report(sbom)
    assert g["total_findings"] == 1
    assert g["sqlite_findings"] == 1
    assert g["target_cves_detected"] == ["CVE-2026-154739"]
    assert s["component_count"] == 1
    assert compare_report_identities(g, s)


def test_trivy_and_triage_loaders(tmp_path):
    trivy = write_json(tmp_path, "trivy.json", {
        "ArtifactName": "image", "Results": [{"Target": "os",
        "Vulnerabilities": [{"VulnerabilityID": "CVE-1", "PkgName": "pkg",
                             "Severity": "HIGH", "InstalledVersion": "1", "FixedVersion": "2"}]}],
    })
    triage = write_json(tmp_path, "triage.json", {
        "total_findings": 1, "human_review_required": 1, "auto_dismissed": 0,
        "findings": [{"id": "CVE-1", "review_required": True}],
    })
    assert load_trivy_report(trivy)["severity_counts"] == {"HIGH": 1}
    assert load_triage_report(triage)["human_review_required"] == 1


def test_checkov_and_zap_loaders(tmp_path):
    checkov = write_json(tmp_path, "checkov.json", {
        "results": {"failed_checks": [{"check_id": "CKV_DOCKER_1"}]},
    })
    zap = write_json(tmp_path, "zap.json", {
        "site": [{"alerts": [{"alert": "Missing header", "riskdesc": "Low (Medium)"}]}],
    })
    assert load_checkov_report(checkov)["failed_checks"] == 1
    assert load_zap_report(zap)["alert_count"] == 1


def test_opa_decision_and_missing_files(tmp_path):
    decision = tmp_path / "decision.txt"
    decision.write_text("true\n", encoding="utf-8")
    assert load_opa_decision(decision) == "true"
    assert load_opa_decision(tmp_path / "missing.txt") is None
    assert load_grype_report(tmp_path / "missing.json") is None
