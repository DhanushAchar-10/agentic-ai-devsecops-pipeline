"""Deterministic, fail-closed triage for Trivy vulnerability findings.

This first agentic-triage stage enriches scanner findings with transparent
priority and remediation guidance. It never auto-dismisses findings; uncertain
cases remain explicitly marked for human review.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

SEVERITY_SCORE = {"CRITICAL": 100, "HIGH": 80, "MEDIUM": 50, "LOW": 20, "UNKNOWN": 10}


def triage_finding(finding: dict[str, Any]) -> dict[str, Any]:
    severity = str(finding.get("Severity", "UNKNOWN")).upper()
    if severity not in SEVERITY_SCORE:
        severity = "UNKNOWN"

    fixed_version = str(finding.get("FixedVersion") or "").strip()
    has_fix = bool(fixed_version)
    score = min(100, SEVERITY_SCORE[severity] + (10 if has_fix else 0))

    if severity in {"CRITICAL", "HIGH"}:
        category = "urgent-remediation"
        action = (
            f"Validate compatibility and upgrade to fixed version {fixed_version}."
            if has_fix else
            "Review the vendor advisory and apply compensating controls; no fixed version is listed."
        )
    elif severity == "MEDIUM":
        category = "planned-remediation"
        action = (
            f"Schedule a tested upgrade to fixed version {fixed_version}."
            if has_fix else
            "Review the advisory and track remediation; no fixed version is listed."
        )
    elif severity == "LOW":
        category = "monitor-and-remediate"
        action = (
            f"Include fixed version {fixed_version} in routine maintenance."
            if has_fix else
            "Monitor the vendor advisory for remediation guidance."
        )
    else:
        category = "investigate"
        action = "Validate the finding and severity with the package/vendor advisory."

    return {
        "id": str(finding.get("VulnerabilityID") or "UNKNOWN"),
        "package": str(finding.get("PkgName") or "UNKNOWN"),
        "installed_version": str(finding.get("InstalledVersion") or "UNKNOWN"),
        "fixed_version": fixed_version or None,
        "target": str(finding.get("_target") or "UNKNOWN"),
        "severity": severity,
        "risk_score": score,
        "category": category,
        "recommended_action": action,
        "review_required": True,
        "false_positive_status": "not_assessed",
    }


def triage_report(report: dict[str, Any]) -> dict[str, Any]:
    results = report.get("Results")
    if not isinstance(results, list):
        raise ValueError("Trivy report must contain a Results array")

    findings: list[dict[str, Any]] = []
    for result in results:
        if not isinstance(result, dict):
            raise ValueError("Trivy Results contains a malformed entry")
        vulnerabilities = result.get("Vulnerabilities") or []
        if not isinstance(vulnerabilities, list):
            raise ValueError("Vulnerabilities must be an array or null")
        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                raise ValueError("Trivy report contains a malformed vulnerability")
            item = dict(vulnerability)
            item["_target"] = result.get("Target", "UNKNOWN")
            findings.append(triage_finding(item))

    findings.sort(key=lambda item: (-item["risk_score"], item["id"], item["package"]))
    return {
        "artifact": str(report.get("ArtifactName") or "UNKNOWN"),
        "total_findings": len(findings),
        "auto_dismissed": 0,
        "human_review_required": len(findings),
        "findings": findings,
    }


def render_markdown(analysis: dict[str, Any]) -> str:
    lines = [
        "# Agentic Security Alert Triage",
        "",
        f"- Artifact: {analysis['artifact']}",
        f"- Findings triaged: {analysis['total_findings']}",
        f"- Auto-dismissed: {analysis['auto_dismissed']}",
        f"- Human review required: {analysis['human_review_required']}",
        "",
        "> Triage is advisory. No finding is automatically suppressed or marked false positive.",
        "",
    ]
    if not analysis["findings"]:
        lines.append("No vulnerability findings were present in the supplied report.")
    for item in analysis["findings"]:
        lines.extend([
            f"## {item['severity']} — {item['id']}",
            f"- Package: {item['package']} ({item['installed_version']})",
            f"- Target: {item['target']}",
            f"- Risk score: {item['risk_score']}/100",
            f"- Triage: {item['category']}",
            f"- Fixed version: {item['fixed_version'] or 'Not listed'}",
            f"- Recommended action: {item['recommended_action']}",
            "- Status: Human review required; false-positive status not assessed.",
            "",
        ])
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--json-output", type=Path, required=True)
    parser.add_argument("--markdown-output", type=Path, required=True)
    args = parser.parse_args()
    try:
        report = json.loads(args.report.read_text(encoding="utf-8"))
        if not isinstance(report, dict):
            raise ValueError("Trivy report root must be a JSON object")
        analysis = triage_report(report)
        for path, content in (
            (args.json_output, json.dumps(analysis, indent=2) + "\n"),
            (args.markdown_output, render_markdown(analysis) + "\n"),
        ):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        parser.error(str(exc))
    print(f"Triaged {analysis['total_findings']} findings; none were auto-dismissed.")


if __name__ == "__main__":
    main()
