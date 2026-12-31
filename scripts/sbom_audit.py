"""Validate a CycloneDX SBOM and produce a concise audit report."""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any


def audit_sbom(sbom: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(sbom, dict) or sbom.get("bomFormat") != "CycloneDX":
        raise ValueError("Input is not a CycloneDX SBOM")
    components = sbom.get("components")
    if not isinstance(components, list):
        raise ValueError("CycloneDX SBOM must contain a components array")
    refs: list[str] = []
    missing_purl = 0
    missing_hash = 0
    missing_license = 0
    types: Counter[str] = Counter()
    for component in components:
        if not isinstance(component, dict):
            raise ValueError("SBOM contains a malformed component")
        ref = component.get("bom-ref")
        if isinstance(ref, str):
            refs.append(ref)
        if not component.get("purl"):
            missing_purl += 1
        if not component.get("hashes"):
            missing_hash += 1
        if not component.get("licenses"):
            missing_license += 1
        types[str(component.get("type", "unknown"))] += 1
    duplicates = sorted({ref for ref in refs if refs.count(ref) > 1})
    return {
        "bom_format": "CycloneDX",
        "spec_version": sbom.get("specVersion"),
        "serial_number_present": bool(sbom.get("serialNumber")),
        "version": sbom.get("version"),
        "component_count": len(components),
        "component_types": dict(types),
        "duplicate_bom_refs": duplicates,
        "components_missing_purl": missing_purl,
        "components_missing_hash": missing_hash,
        "components_missing_license_metadata": missing_license,
        "metadata_timestamp": (sbom.get("metadata") or {}).get("timestamp"),
        "audit_status": "review_required" if duplicates else "structurally_valid",
        "limitations": [
            "Structural validation is not proof that the SBOM is complete or accurate.",
            "License metadata absence is reported for review, not treated as a legal conclusion.",
            "Verify the detached Cosign signature separately before trusting this report.",
        ],
    }


def render_markdown(report: dict[str, Any]) -> str:
    return "\\n".join([
        "# SBOM Audit Report", "",
        f"- Format: {report['bom_format']} {report.get('spec_version') or 'unknown'}",
        f"- Components: {report['component_count']}",
        f"- Duplicate BOM references: {len(report['duplicate_bom_refs'])}",
        f"- Components missing package URL: {report['components_missing_purl']}",
        f"- Components missing hashes: {report['components_missing_hash']}",
        f"- Components missing license metadata: {report['components_missing_license_metadata']}",
        f"- Structural status: {report['audit_status']}", "",
        "## Scope", "",
        *[f"- {item}" for item in report["limitations"]], "",
    ])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sbom", type=Path, required=True)
    parser.add_argument("--json-output", type=Path, required=True)
    parser.add_argument("--markdown-output", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = audit_sbom(json.loads(args.sbom.read_text(encoding="utf-8")))
        args.json_output.parent.mkdir(parents=True, exist_ok=True)
        args.json_output.write_text(json.dumps(report, indent=2) + "\\n", encoding="utf-8")
        args.markdown_output.write_text(render_markdown(report), encoding="utf-8")
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        parser.error(str(exc))
    print(f"Audited {report['component_count']} CycloneDX components.")


if __name__ == "__main__":
    main()
