import json

from dashboard.data_loader import (
    load_grype_report,
    load_sbom_report,
    compare_report_identities,
)


def test_load_grype_report(tmp_path):
    report = {
        "source": {
            "target": {
                "imageID": "image-123",
                "manifestDigest": "digest-123",
                "userInput": "test-image:latest",
            }
        },
        "matches": [
            {
                "vulnerability": {
                    "id": "CVE-2026-154739",
                    "severity": "Medium",
                },
                "artifact": {"name": "python"},
            },
            {
                "vulnerability": {
                    "id": "CVE-2026-154740",
                    "severity": "Low",
                },
                "artifact": {"name": "sqlite-libs"},
            },
        ],
    }

    path = tmp_path / "grype.json"
    path.write_text(json.dumps(report))

    result = load_grype_report(path)

    assert result["total_findings"] == 2
    assert result["severity_counts"] == {
        "Medium": 1,
        "Low": 1,
    }
    assert result["sqlite_findings"] == 1
    assert len(result["target_cves_detected"]) == 2
    assert result["image_id"] == "image-123"


def test_load_sbom_report(tmp_path):
    report = {
        "metadata": {
            "timestamp": "2026-12-30T04:49:45Z",
            "component": {
                "bom-ref": "image-123",
                "version": "digest-123",
                "name": "devsecops-app",
            },
        },
        "components": [{}, {}, {}],
    }

    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(report))

    result = load_sbom_report(path)

    assert result["component_count"] == 3
    assert result["image_id"] == "image-123"
    assert result["manifest_digest"] == "digest-123"


def test_matching_report_identities():
    grype = {
        "image_id": "image-123",
        "manifest_digest": "digest-123",
    }

    sbom = {
        "image_id": "image-123",
        "manifest_digest": "digest-123",
    }

    assert compare_report_identities(grype, sbom) is True


def test_mismatched_report_identities():
    grype = {
        "image_id": "image-123",
        "manifest_digest": "digest-123",
    }

    sbom = {
        "image_id": "image-456",
        "manifest_digest": "digest-456",
    }

    assert compare_report_identities(grype, sbom) is False


def test_missing_report_returns_none(tmp_path):
    result = load_grype_report(tmp_path / "missing.json")

    assert result is None


def test_matching_docker_and_grype_layers():
    grype = {
        "layers": [
            "sha256:layer1",
            "sha256:layer2",
            "sha256:layer3",
        ]
    }

    docker_layers = [
        "sha256:layer1",
        "sha256:layer2",
        "sha256:layer3",
    ]

    from dashboard.data_loader import compare_image_layers

    assert compare_image_layers(grype, docker_layers)


def test_mismatched_docker_and_grype_layers():
    grype = {
        "layers": [
            "sha256:layer1",
            "sha256:layer2",
        ]
    }

    docker_layers = [
        "sha256:layer1",
        "sha256:different",
    ]

    from dashboard.data_loader import compare_image_layers

    assert not compare_image_layers(grype, docker_layers)


def test_missing_docker_or_grype_layers():
    from dashboard.data_loader import compare_image_layers

    assert not compare_image_layers(None, ["sha256:layer1"])
    assert not compare_image_layers({"layers": []}, ["sha256:layer1"])
    assert not compare_image_layers({"layers": ["sha256:layer1"]}, [])
