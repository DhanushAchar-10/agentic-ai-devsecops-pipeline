"""Safe, format-tolerant loaders for the unified security evidence dashboard."""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

TARGET_CVES = {"CVE-2026-154739", "CVE-2026-154740"}


def load_json_report(path: str | Path) -> Any | None:
    """Load a JSON artifact; return None for missing or invalid files."""
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None


def load_grype_report(path: str | Path) -> dict[str, Any] | None:
    report = load_json_report(path)
    if not isinstance(report, dict):
        return None
    matches = report.get("matches") or []
    if not isinstance(matches, list):
        return None
    counts = Counter(
        str((m.get("vulnerability") or {}).get("severity", "Unknown")).capitalize()
        for m in matches if isinstance(m, dict)
    )
    target = (report.get("source") or {}).get("target") or {}
    ids = {
        (m.get("vulnerability") or {}).get("id")
        for m in matches if isinstance(m, dict)
    }
    return {
        "total_findings": len(matches),
        "severity_counts": dict(counts),
        "image_id": target.get("imageID"),
        "manifest_digest": target.get("manifestDigest"),
        "image_tag": target.get("userInput"),
        "layers": [
            layer.get("digest") if isinstance(layer, dict) else layer
            for layer in (target.get("layers") or [])
        ],
        "sqlite_findings": sum(
            "sqlite" in str((m.get("artifact") or {}).get("name", "")).lower()
            for m in matches if isinstance(m, dict)
        ),
        "target_cves_detected": sorted(TARGET_CVES.intersection(ids)),
    }


def load_sbom_report(path: str | Path) -> dict[str, Any] | None:
    report = load_json_report(path)
    if not isinstance(report, dict):
        return None
    metadata = report.get("metadata") or {}
    component = metadata.get("component") or {}
    return {
        "timestamp": metadata.get("timestamp"),
        "component_count": len(report.get("components") or []),
        "image_id": component.get("bom-ref"),
        "manifest_digest": component.get("version"),
        "image_name": component.get("name"),
    }


def compare_report_identities(grype: dict[str, Any] | None, sbom: dict[str, Any] | None) -> bool:
    return bool(
        grype and sbom
        and grype.get("image_id") and sbom.get("image_id")
        and grype.get("manifest_digest") and sbom.get("manifest_digest")
        and grype["image_id"] == sbom["image_id"]
        and grype["manifest_digest"] == sbom["manifest_digest"]
    )


def compare_image_layers(grype: dict[str, Any] | None, docker_layers: list[str]) -> bool:
    return bool(grype and grype.get("layers") and docker_layers and grype["layers"] == docker_layers)


def load_trivy_report(path: str | Path) -> dict[str, Any] | None:
    report = load_json_report(path)
    if not isinstance(report, dict) or not isinstance(report.get("Results"), list):
        return None
    counts: Counter[str] = Counter()
    findings: list[dict[str, Any]] = []
    for result in report["Results"]:
        if not isinstance(result, dict):
            continue
        for item in result.get("Vulnerabilities") or []:
            if not isinstance(item, dict):
                continue
            severity = str(item.get("Severity") or "UNKNOWN").upper()
            counts[severity] += 1
            findings.append({
                "id": item.get("VulnerabilityID", "UNKNOWN"),
                "package": item.get("PkgName", "UNKNOWN"),
                "installed": item.get("InstalledVersion", ""),
                "fixed": item.get("FixedVersion", ""),
                "severity": severity,
                "target": result.get("Target", ""),
            })
    return {"artifact": report.get("ArtifactName"), "total_findings": len(findings),
            "severity_counts": dict(counts), "findings": findings}


def load_triage_report(path: str | Path) -> dict[str, Any] | None:
    report = load_json_report(path)
    if not isinstance(report, dict) or not isinstance(report.get("findings"), list):
        return None
    return report


def load_checkov_report(path: str | Path) -> dict[str, Any] | None:
    report = load_json_report(path)
    if report is None:
        return None
    records = report if isinstance(report, list) else report.get("results", {}).get("failed_checks", [])
    if not isinstance(records, list):
        records = []
    summary = report.get("summary", {}) if isinstance(report, dict) else {}
    return {"failed_checks": len(records), "summary": summary, "findings": records}


def load_zap_report(path: str | Path) -> dict[str, Any] | None:
    report = load_json_report(path)
    if not isinstance(report, dict):
        return None
    sites = report.get("site") or []
    alerts = []
    for site in sites:
        if isinstance(site, dict):
            alerts.extend(site.get("alerts") or [])
    counts: Counter[str] = Counter()
    for alert in alerts:
        if isinstance(alert, dict):
            counts[str(alert.get("riskdesc") or alert.get("riskcode") or "Unknown")] += 1
    return {"alert_count": len(alerts), "risk_counts": dict(counts), "alerts": alerts}


def load_opa_decision(path: str | Path) -> str | None:
    try:
        value = Path(path).read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return value if value in {"true", "false"} else None


def file_status(path: str | Path) -> str:
    candidate = Path(path)
    if not candidate.exists():
        return "Missing"
    return "Available" if candidate.stat().st_size else "Empty"
