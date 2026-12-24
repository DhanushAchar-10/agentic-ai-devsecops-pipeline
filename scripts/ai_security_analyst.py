import argparse
import json
from pathlib import Path

def load_security_report(report_path):
    """
    Load a JSON security report safely.
    """

    path = Path(report_path)

    if not path.exists():
        raise FileNotFoundError(
            f"Security report not found: {path}"
        )

    if not path.is_file():
        raise ValueError(
            f"Expected a file: {path}"
        )

    try:
        with path.open("r", encoding="utf-8") as report_file:
            return json.load(report_file)

    except json.JSONDecodeError as error:
        raise ValueError(
            f"Invalid JSON report: {path}"
        ) from error

def extract_trivy_findings(report):
    """
    Extract vulnerability findings from a Trivy JSON report.
    """

    findings = []

    for result in report.get("Results", []):
        for vulnerability in result.get("Vulnerabilities", []) or []:
            findings.append({
                "target": result.get("Target", "Unknown"),
                "id": vulnerability.get("VulnerabilityID", "Unknown"),
                "package": vulnerability.get("PkgName", "Unknown"),
                "installed_version": vulnerability.get(
                    "InstalledVersion", "Unknown"
                ),
                "fixed_version": vulnerability.get(
                    "FixedVersion", "Not available"
                ),
                "severity": vulnerability.get(
                    "Severity", "UNKNOWN"
                )
            })

    return findings

def prioritize_findings(findings):
    """
    Assign priority levels to vulnerability findings.
    """

    priority_order = {
        "CRITICAL": 1,
        "HIGH": 2,
        "MEDIUM": 3,
        "LOW": 4,
        "UNKNOWN": 5
    }

    for finding in findings:
        severity = finding.get("severity", "UNKNOWN").upper()

        finding["priority"] = priority_order.get(
            severity, 5
        )

    return sorted(
        findings,
        key=lambda finding: finding["priority"]
    )

def analyze_trivy_report(report_path):
    """
    Load, extract, and prioritize Trivy vulnerabilities.
    """

    report = load_security_report(report_path)

    findings = extract_trivy_findings(report)

    prioritized_findings = prioritize_findings(findings)

    return {
        "artifact": report.get("ArtifactName", "Unknown"),
        "total_findings": len(prioritized_findings),
        "findings": prioritized_findings
    }

def generate_security_summary(analysis):
    """
    Generate a readable summary of security findings.
    """

    findings = analysis["findings"]

    severity_counts = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "UNKNOWN": 0
    }

    for finding in findings:
        severity = finding.get("severity", "UNKNOWN").upper()

        if severity in severity_counts:
            severity_counts[severity] += 1
        else:
            severity_counts["UNKNOWN"] += 1

    high_critical = (
        severity_counts["HIGH"] + severity_counts["CRITICAL"]
    )

    summary = [
        "AI SECURITY ANALYSIS REPORT",
        "=" * 35,
        f"Artifact: {analysis['artifact']}",
        f"Total vulnerabilities: {analysis['total_findings']}",
        "",
        "SEVERITY SUMMARY",
        "-" * 35,
        f"CRITICAL: {severity_counts['CRITICAL']}",
        f"HIGH:     {severity_counts['HIGH']}",
        f"MEDIUM:   {severity_counts['MEDIUM']}",
        f"LOW:      {severity_counts['LOW']}",
        f"UNKNOWN:  {severity_counts['UNKNOWN']}",
        "",
        f"HIGH/CRITICAL findings: {high_critical}",
        "",
        "VULNERABILITY DETAILS"
    ]

    if not findings:
        summary.append(
            "No vulnerabilities found in the scanned report."
        )
        summary.append(
            "Note: Zero detected vulnerabilities does not guarantee "
            "that the image is completely secure."
        )

    else:
        for finding in findings:
            fixed_version = finding.get(
                "fixed_version", "Not available"
            )

            summary.extend([
                "",
                f"{finding['severity']} | {finding['id']}",
                f"Target: {finding.get('target', 'Unknown')}",
                f"Package: {finding['package']}",
                f"Installed version: {finding.get('installed_version', 'Unknown')}",
                f"Fixed version: {fixed_version}",
                f"Priority: {finding['priority']}"
            ])

            if fixed_version and fixed_version != "Not available":
                summary.append(
                    f"Recommended action: Upgrade to a fixed version "
                    f"({fixed_version}) after compatibility testing."
                )
            else:
                summary.append(
                    "Recommended action: Review the vendor security "
                    "advisory for an available remediation."
                )

    return "\n".join(summary)

def save_security_summary(summary, output_path):
    """
    Save the generated security summary to a text file.
    """

    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    with path.open("w", encoding="utf-8") as output_file:
        output_file.write(summary)

    return path

def generate_ai_analysis(findings):
    """
    Generate AI explanations for prioritized security findings.
    """

    try:
        from .ai_engine import explain_security_findings
    except ImportError:
        from ai_engine import explain_security_findings

    return explain_security_findings(findings)

def run_complete_analysis(report_path):
    """
    Run the complete security analysis workflow.
    """

    analysis = analyze_trivy_report(report_path)

    ai_explanation = generate_ai_analysis(
        analysis["findings"]
    )

    return {
        "artifact": analysis["artifact"],
        "total_findings": analysis["total_findings"],
        "findings": analysis["findings"],
        "ai_explanation": ai_explanation
    }

def generate_complete_report(report_path, output_path):
    """
    Generate and save a complete security and AI analysis report.
    """

    result = run_complete_analysis(report_path)

    summary = generate_security_summary(result)

    complete_report = (
        summary
        + "\n\nAI SECURITY EXPLANATION\n"
        + "=" * 35
        + "\n"
        + result["ai_explanation"]
    )

    save_security_summary(complete_report, output_path)

    return complete_report

def main():
    parser = argparse.ArgumentParser(
        description="Analyze a Trivy security report."
    )

    parser.add_argument(
        "--report",
        default="reports/trivy-report.json",
        help="Path to the Trivy JSON report."
    )

    parser.add_argument(
        "--output",
        default="reports/complete-ai-security-report.txt",
        help="Path for the generated analysis report."
    )

    parser.add_argument(
        "--ai-explanations",
        action="store_true",
        help="Enable optional OpenAI explanations."
    )

    args = parser.parse_args()

    try:
        if args.ai_explanations:
            result = generate_complete_report(
                args.report,
                args.output
            )
        else:
            analysis = analyze_trivy_report(args.report)
            result = generate_security_summary(analysis)
            save_security_summary(result, args.output)

        print("AI Security Analysis completed successfully.")
        print("Report saved to:", args.output)

    except (FileNotFoundError, ValueError) as error:
        print("Analysis failed:", error)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
