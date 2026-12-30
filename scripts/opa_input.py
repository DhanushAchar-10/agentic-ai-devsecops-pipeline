"""Build fail-closed OPA input from a Trivy JSON report."""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

DIGEST_RE = re.compile(r"^sha256:[a-f0-9]{64}$")
VALID_SEVERITIES = {"UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"}


def trivy_counts(report: dict[str, Any]) -> dict[str, int]:
    """Count HIGH and CRITICAL findings, rejecting malformed scanner output."""
    results = report.get("Results")
    if not isinstance(results, list):
        raise ValueError("Trivy report is missing a valid Results array")

    counts = {"high": 0, "critical": 0}
    for result in results:
        if not isinstance(result, dict):
            raise ValueError("Trivy Results contains a malformed entry")
        vulnerabilities = result.get("Vulnerabilities") or []
        if not isinstance(vulnerabilities, list):
            raise ValueError("Trivy Vulnerabilities must be an array or null")
        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                raise ValueError("Trivy report contains a malformed vulnerability")
            severity = vulnerability.get("Severity")
            if not isinstance(severity, str) or severity.upper() not in VALID_SEVERITIES:
                raise ValueError("Trivy vulnerability has a missing or invalid Severity")
            normalized = severity.lower()
            if normalized in counts:
                counts[normalized] += 1
    return counts


def build_input(
    report: dict[str, Any],
    image_digest: str,
    signature_verified: bool,
    provenance_verified: bool,
) -> dict[str, Any]:
    if not DIGEST_RE.fullmatch(image_digest):
        raise ValueError("Image digest must be a valid sha256 digest")
    if signature_verified is not True or provenance_verified is not True:
        raise ValueError("Signature and provenance verification must both succeed")
    counts = trivy_counts(report)
    return {
        "image": {
            "reference": "ghcr.io/dhanushachar-10/agentic-ai-devsecops-pipeline",
            "digest": image_digest,
        },
        "signature": {"verified": signature_verified},
        "provenance": {"verified": provenance_verified},
        "vulnerabilities": counts,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", required=True, type=Path)
    parser.add_argument("--image-digest", required=True)
    parser.add_argument("--signature-verified", action="store_true", required=True)
    parser.add_argument("--provenance-verified", action="store_true", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()

    try:
        report = json.loads(args.report.read_text(encoding="utf-8"))
        if not isinstance(report, dict):
            raise ValueError("Trivy report root must be a JSON object")
        policy_input = build_input(
            report,
            args.image_digest,
            args.signature_verified,
            args.provenance_verified,
        )
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(
            json.dumps(policy_input, indent=2) + "\\n",
            encoding="utf-8",
        )
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
