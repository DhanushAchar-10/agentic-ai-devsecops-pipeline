import pytest

from scripts.sbom_audit import audit_sbom, render_markdown


def test_audit_counts_components_and_missing_metadata():
    report = audit_sbom({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": "urn:uuid:test",
        "version": 1,
        "metadata": {"timestamp": "2026-01-01T00:00:00Z"},
        "components": [
            {"type": "library", "bom-ref": "pkg:a", "purl": "pkg:pypi/a@1", "hashes": [{"alg": "SHA-256", "content": "abc"}], "licenses": [{"license": {"id": "MIT"}}]},
            {"type": "library", "bom-ref": "pkg:b"},
        ],
    })
    assert report["component_count"] == 2
    assert report["components_missing_purl"] == 1
    assert report["components_missing_hash"] == 1
    assert report["components_missing_license_metadata"] == 1
    assert "SBOM Audit Report" in render_markdown(report)


def test_duplicate_bom_refs_are_flagged():
    report = audit_sbom({"bomFormat": "CycloneDX", "components": [
        {"bom-ref": "same"}, {"bom-ref": "same"}
    ]})
    assert report["duplicate_bom_refs"] == ["same"]
    assert report["audit_status"] == "review_required"


def test_non_cyclonedx_input_fails_closed():
    with pytest.raises(ValueError, match="not a CycloneDX"):
        audit_sbom({"bomFormat": "SPDX", "components": []})
