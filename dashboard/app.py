"""Unified view of locally downloaded CI security evidence artifacts."""
from pathlib import Path
import json
import subprocess
import sys

import streamlit as st

from dashboard.data_loader import (
    load_checkov_report, load_grype_report, load_opa_decision,
    load_sbom_report, load_triage_report, load_trivy_report, load_zap_report,
)

ROOT = Path(__file__).resolve().parents[1]
REPORTS = ROOT / "reports"
FILES = {
    "SBOM": REPORTS / "sbom.cyclonedx.json",
    "SBOM audit": REPORTS / "sbom-audit.json",
    "AI triage enrichment": REPORTS / "ai-triage-enrichment.json",
    "Grype": REPORTS / "grype-report.json",
    "Trivy": REPORTS / "trivy-report.json",
    "Checkov": REPORTS / "checkov-report.json",
    "ZAP": REPORTS / "zap-baseline-report.json",
    "AI triage": REPORTS / "agentic-triage.json",
    "OPA decision": REPORTS / "opa-deployment-decision.txt",
    "SBOM signature bundle": REPORTS / "sbom.sigstore.json",
    "Image signature verification": REPORTS / "cosign-image-verification.json",
    "Provenance verification": REPORTS / "provenance-verification.json",
}

st.set_page_config(page_title="DevSecOps Security Dashboard", page_icon="🛡️", layout="wide")
st.title("🛡️ Unified DevSecOps Security Dashboard")
st.caption("Consolidated view of downloaded CI evidence. Missing artifacts are shown as unavailable, never treated as passing.")
manifest_path = REPORTS / "ci-artifact-manifest.json"
try:
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
except (OSError, UnicodeDecodeError, json.JSONDecodeError):
    manifest = None

if manifest:
    st.success(
        f"Evidence source: GitHub Actions run #{manifest.get('run_id')} "
        f"on {manifest.get('branch')} — commit {str(manifest.get('commit_sha', 'unknown'))[:12]}"
    )
else:
    st.warning("CI artifact manifest is missing. Run scripts/download_ci_artifacts.py before comparing evidence.")
st.info("Use scripts/download_ci_artifacts.py to fetch reports from the latest successful main-branch run. The dashboard can independently verify the SBOM bundle when Cosign is installed locally.")

with st.sidebar:
    st.header("Evidence location")
    st.code(str(REPORTS))
    if st.button("Refresh evidence"):
        st.rerun()

sbom = load_sbom_report(FILES["SBOM"])
grype = load_grype_report(FILES["Grype"])
trivy = load_trivy_report(FILES["Trivy"])
checkov = load_checkov_report(FILES["Checkov"])
zap = load_zap_report(FILES["ZAP"])
triage = load_triage_report(FILES["AI triage"])
opa = load_opa_decision(FILES["OPA decision"])

st.subheader("Evidence availability")
status_rows = [{"Evidence": name, "Status": "Available" if path.exists() and path.stat().st_size else "Missing"}
               for name, path in FILES.items()]
st.dataframe(status_rows, use_container_width=True, hide_index=True)

st.subheader("Security overview")
a, b, c, d, e = st.columns(5)
a.metric("SBOM components", sbom["component_count"] if sbom else "N/A")
b.metric("Grype findings", grype["total_findings"] if grype else "N/A")
c.metric("Trivy findings", trivy["total_findings"] if trivy else "N/A")
d.metric("ZAP alerts", zap["alert_count"] if zap else "N/A")
e.metric("OPA decision", opa.upper() if opa else "N/A")

tabs = st.tabs(["Supply chain", "Vulnerabilities", "AI triage", "IaC & DAST", "Policy evidence"])

with tabs[0]:
    st.subheader("SBOM inventory and signing evidence")
    if sbom:
        st.json(sbom)
        st.caption("SBOM metadata and component count are parsed from CycloneDX.")
    else:
        st.warning("CycloneDX SBOM is not available.")
    sig_path = FILES["SBOM signature bundle"]
    image_sig_path = FILES["Image signature verification"]
    prov_path = FILES["Provenance verification"]
    st.write("SBOM signature bundle:", "Present" if sig_path.exists() else "Missing")
    st.write("Published image signature verification:", "Evidence present" if image_sig_path.exists() else "Missing")
    st.write("Provenance verification:", "Evidence present" if prov_path.exists() else "Missing")
    st.subheader("Independent SBOM signature verification")
    st.caption("This runs Cosign locally against the downloaded SBOM and bundle. Missing files or a missing Cosign binary are not treated as verified.")
    if st.button("Verify SBOM signature with Cosign"):
        identity = "https://github.com/DhanushAchar-10/agentic-ai-devsecops-pipeline/.github/workflows/ci.yml@refs/heads/main"
        try:
            result = subprocess.run(
                [sys.executable, str(ROOT / "scripts/verify_sbom_signature.py"),
                 "--sbom", str(FILES["SBOM"]),
                 "--bundle", str(FILES["SBOM signature bundle"]),
                 "--identity", identity],
                capture_output=True, text=True, timeout=70, check=False,
            )
            if result.returncode == 0:
                st.success("Cosign independently verified the SBOM signature.")
            else:
                st.error("Cosign verification failed or could not be completed.")
            st.code((result.stdout + result.stderr)[-4000:])
        except (OSError, subprocess.TimeoutExpired) as exc:
            st.error(f"Verification unavailable: {exc}")
    audit_path = FILES["SBOM audit"]
    if audit_path.exists():
        try:
            st.subheader("SBOM audit summary")
            st.json(json.loads(audit_path.read_text(encoding="utf-8")))
        except (OSError, json.JSONDecodeError):
            st.warning("SBOM audit report is invalid.")
    if grype and sbom:
        identity_ok = bool(grype.get("image_id") and sbom.get("image_id")
                           and grype.get("manifest_digest") and sbom.get("manifest_digest")
                           and grype["image_id"] == sbom["image_id"]
                           and grype["manifest_digest"] == sbom["manifest_digest"])
        if identity_ok:
            st.success("Grype report and SBOM image identity match.")
        else:
            st.warning("Grype/SBOM identity could not be confirmed as matching.")
    else:
        st.caption("Identity comparison requires both Grype and SBOM reports.")

with tabs[1]:
    st.subheader("Container vulnerability findings")
    for name, report in (("Grype", grype), ("Trivy", trivy)):
        st.markdown(f"**{name}**")
        if report:
            st.write("Severity counts")
            st.bar_chart(report.get("severity_counts", {}))
            if report.get("findings"):
                st.dataframe(report["findings"], use_container_width=True, hide_index=True)
            elif name == "Grype":
                st.write("Image:", report.get("image_tag") or "Unknown")
                st.write("SQLite package findings:", report.get("sqlite_findings", 0))
        else:
            st.warning(f"{name} report is unavailable.")

with tabs[2]:
    st.subheader("Security alert triage")
    if triage:
        st.metric("Findings requiring human review", triage.get("human_review_required", len(triage["findings"])))
        st.metric("Automatically dismissed", triage.get("auto_dismissed", 0))
        st.caption("Triage is advisory; findings are not automatically suppressed or confirmed false positives.")
        if triage["findings"]:
            st.dataframe(triage["findings"], use_container_width=True, hide_index=True)
        ai_path = FILES["AI triage enrichment"]
        if ai_path.exists():
            try:
                ai_report = json.loads(ai_path.read_text(encoding="utf-8"))
                st.subheader("OpenAI advisory enrichment")
                st.caption(ai_report.get("notice", "AI output is advisory and requires human review."))
                st.json(ai_report)
            except (OSError, json.JSONDecodeError):
                st.warning("AI triage enrichment report is invalid.")
        else:
            st.success("No findings were present in the triage report.")
    else:
        st.warning("Agentic triage JSON is unavailable.")

with tabs[3]:
    st.subheader("Checkov infrastructure checks")
    if checkov:
        st.json({"failed_checks": checkov["failed_checks"], "summary": checkov["summary"]})
        if checkov["findings"]:
            st.dataframe(checkov["findings"], use_container_width=True, hide_index=True)
    else:
        st.warning("Checkov report is unavailable.")
    st.divider()
    st.subheader("OWASP ZAP Baseline")
    if zap:
        st.metric("Passive-scan alerts", zap["alert_count"])
        if zap["risk_counts"]:
            st.bar_chart(zap["risk_counts"])
        if zap["alerts"]:
            st.dataframe(zap["alerts"], use_container_width=True, hide_index=True)
        st.caption("ZAP Baseline is a passive baseline scan, not active exploitation or a complete DAST assessment.")
    else:
        st.warning("ZAP JSON report is unavailable.")

with tabs[4]:
    st.subheader("OPA zero-trust deployment decision")
    if opa == "true":
        st.success("OPA decision: ALLOW")
    elif opa == "false":
        st.error("OPA decision: DENY")
    else:
        st.warning("OPA decision evidence is missing or invalid.")
    st.caption("A recorded decision is displayed as evidence only. This dashboard does not re-evaluate the Rego policy or independently verify Cosign attestations.")

st.divider()
st.caption("Source run: " + (str(manifest.get("run_id")) if manifest else "not recorded") + ". A missing report is not a clean scan; compare evidence only when its manifest identifies the intended workflow run and commit.")
