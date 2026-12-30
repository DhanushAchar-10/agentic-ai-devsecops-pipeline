import json
from pathlib import Path
from collections import Counter


TARGET_CVES = {
    "CVE-2026-154739",
    "CVE-2026-154740",
}


def load_json_report(path):
    """Load a JSON report safely."""
    report_path = Path(path)

    if not report_path.exists():
        return None

    try:
        return json.loads(report_path.read_text())
    except (json.JSONDecodeError, OSError):
        return None


def load_grype_report(path):
    """Extract useful information from a Grype JSON report."""
    report = load_json_report(path)

    if report is None:
        return None

    matches = report.get("matches", [])
    source = report.get("source", {})
    target = source.get("target", {})

    severity_counts = Counter(
        match.get("vulnerability", {}).get(
            "severity", "Unknown"
        ).capitalize()
        for match in matches
    )

    sqlite_matches = [
        match for match in matches
        if "sqlite" in (
            match.get("artifact", {}).get("name", "")
        ).lower()
    ]

    detected_cves = {
        match.get("vulnerability", {}).get("id")
        for match in matches
    }

    return {
        "total_findings": len(matches),
        "severity_counts": dict(severity_counts),
        "sqlite_findings": len(sqlite_matches),
        "target_cves_detected": sorted(
            TARGET_CVES.intersection(detected_cves)
        ),
        "image_id": target.get("imageID"),
        "manifest_digest": target.get("manifestDigest"),
        "image_tag": target.get("userInput"),
        "layers": [
            layer.get("digest") if isinstance(layer, dict) else layer
            for layer in (target.get("layers") or [])
        ],
    }


def compare_image_layers(grype, docker_layers):
    """Compare Grype and Docker image layer digests."""
    if not grype or not docker_layers:
        return False

    grype_layers = grype.get("layers", [])

    if not grype_layers:
        return False

    return grype_layers == docker_layers


def load_sbom_report(path):
    """Extract metadata from a CycloneDX SBOM."""
    report = load_json_report(path)

    if report is None:
        return None

    metadata = report.get("metadata", {})
    component = metadata.get("component", {})

    return {
        "timestamp": metadata.get("timestamp"),
        "component_count": len(report.get("components", [])),
        "image_id": component.get("bom-ref"),
        "manifest_digest": component.get("version"),
        "image_name": component.get("name"),
    }


def compare_report_identities(grype, sbom):
    """Check whether the Grype report and SBOM identify the same image."""
    if not grype or not sbom:
        return False

    return (
        grype.get("image_id") == sbom.get("image_id")
        and grype.get("manifest_digest")
        == sbom.get("manifest_digest")
    )
