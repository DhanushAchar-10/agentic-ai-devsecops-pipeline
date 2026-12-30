import subprocess
from pathlib import Path

import streamlit as st

from dashboard.data_loader import (
    load_grype_report,
    load_sbom_report,
    compare_report_identities,
    compare_image_layers,
)

ROOT = Path(__file__).resolve().parents[1]

CI_GRYPE_PATH = ROOT / "reports" / "grype-report.json"
LOCAL_GRYPE_PATH = ROOT / "reports" / "grype-sqlite-final.json"
SBOM_PATH = ROOT / "reports" / "sbom.cyclonedx.json"

st.set_page_config(
    page_title="Agentic AI DevSecOps Dashboard",
    page_icon="🛡️",
    layout="wide",
)

st.title("🛡️ Agentic AI DevSecOps Security Dashboard")
st.caption(
    "Container security • Vulnerability assessment • "
    "Software supply-chain visibility"
)

# Load reports
ci_grype = load_grype_report(CI_GRYPE_PATH)
local_grype = load_grype_report(LOCAL_GRYPE_PATH)
sbom = load_sbom_report(SBOM_PATH)

# Project overview
st.header("Project security overview")

col1, col2, col3 = st.columns(3)

col1.metric(
    "CI Grype findings",
    ci_grype["total_findings"] if ci_grype else "N/A",
)

col2.metric(
    "SQLite-patched scan findings",
    local_grype["total_findings"] if local_grype else "N/A",
)

col3.metric(
    "SBOM components",
    sbom["component_count"] if sbom else "N/A",
)

st.divider()

# CI report and SBOM identity verification
st.header("1. CI scan and SBOM verification")

if ci_grype and sbom:
    identity_matches = compare_report_identities(ci_grype, sbom)

    if identity_matches:
        st.success(
            "Image identity match: CI Grype report and SBOM "
            "refer to the same image."
        )
    else:
        st.error(
            "Image identity mismatch: CI Grype report and SBOM "
            "do not identify the same image."
        )

    left, right = st.columns(2)

    with left:
        st.subheader("CI Grype report")
        st.write("Image tag:", ci_grype["image_tag"])
        st.code(ci_grype["image_id"] or "Unknown")
        st.write("Manifest digest:")
        st.code(ci_grype["manifest_digest"] or "Unknown")

        st.subheader("Severity distribution")

        if ci_grype["severity_counts"]:
            st.bar_chart(ci_grype["severity_counts"])
        else:
            st.info("No findings recorded in this report.")

    with right:
        st.subheader("CycloneDX SBOM")
        st.write("Image name:", sbom["image_name"])
        st.write("Generated:", sbom["timestamp"])
        st.write("Component count:", sbom["component_count"])
        st.write("SBOM image reference:")
        st.code(sbom["image_id"] or "Unknown")
        st.write("SBOM manifest digest:")
        st.code(sbom["manifest_digest"] or "Unknown")

else:
    st.warning(
        "CI Grype report or SBOM is missing or could not be parsed."
    )

st.divider()

# Local SQLite-patched image scan
st.header("2. SQLite-patched image assessment")

if local_grype:
    st.info(
        "This is a separate local Grype scan. "
        "Do not interpret it as the CI scan or as a scan of "
        "the current Docker image unless the image identities match."
    )

    col1, col2, col3 = st.columns(3)

    col1.metric(
        "Total findings",
        local_grype["total_findings"],
    )

    col2.metric(
        "SQLite findings",
        local_grype["sqlite_findings"],
    )

    col3.metric(
        "Target CVEs detected",
        len(local_grype["target_cves_detected"]),
    )

    st.subheader("Local scan severity distribution")
    st.bar_chart(local_grype["severity_counts"])

    if local_grype["sqlite_findings"] == 0:
        st.success("No SQLite package findings in this Grype report.")
    else:
        st.warning("SQLite package findings were detected.")

    if not local_grype["target_cves_detected"]:
        st.success(
            "Neither target CVE was detected in this Grype report."
        )
    else:
        st.error(
            "Target CVEs detected: "
            + ", ".join(local_grype["target_cves_detected"])
        )

    st.write("Scanned image tag:", local_grype["image_tag"])
    st.write("Scanned image ID:")
    st.code(local_grype["image_id"] or "Unknown")
    st.write("Manifest digest:")
    st.code(local_grype["manifest_digest"] or "Unknown")

else:
    st.warning(
        "Local SQLite-patched Grype report is unavailable."
    )

st.divider()

# Current local Docker image identity
st.header("3. Current Docker image identity")

try:
    result = subprocess.run(
        [
            "docker",
            "image",
            "inspect",
            "devsecops-app:sqlite-patched",
            "--format",
            "{{json .}}",
        ],
        capture_output=True,
        text=True,
        timeout=5,
        check=False,
    )

    if result.returncode == 0 and result.stdout.strip():
        import json

        docker_data = json.loads(result.stdout)
        current_image_id = docker_data.get("Id")
        docker_layers = (
            docker_data.get("RootFS", {}).get("Layers", [])
        )

        st.write("Docker tag: `devsecops-app:sqlite-patched`")
        st.write("Docker configuration ID:")
        st.code(current_image_id or "Unknown")

        if local_grype:
            layers_match = compare_image_layers(
                local_grype,
                docker_layers,
            )

            if layers_match:
                st.success(
                    "PASS: Grype and Docker have identical "
                    f"image layers ({len(docker_layers)} layers)."
                )
            else:
                st.warning(
                    "Grype and Docker image layers could not "
                    "be confirmed as identical."
                )

            st.caption(
                "Layer digests are compared independently of "
                "the Docker configuration ID and Grype image ID."
            )
    else:
        st.info(
            "Docker image inspection is unavailable in this "
            "dashboard environment."
        )

except (FileNotFoundError, subprocess.TimeoutExpired, ValueError):
    st.info(
        "Docker is unavailable or its image metadata could "
        "not be parsed."
    )

st.divider()

# Report provenance
st.header("4. Report provenance")

with st.expander("View report file locations"):
    st.write("CI Grype:", str(CI_GRYPE_PATH))
    st.write("Local Grype:", str(LOCAL_GRYPE_PATH))
    st.write("CycloneDX SBOM:", str(SBOM_PATH))

with st.expander("View raw report summaries"):
    if ci_grype:
        st.subheader("CI Grype summary")
        st.json(ci_grype)

    if local_grype:
        st.subheader("Local Grype summary")
        st.json(local_grype)

    if sbom:
        st.subheader("SBOM summary")
        st.json(sbom)

st.caption(
    "Dashboard data is read from local JSON files. "
    "Scanner matches are not automatically confirmed vulnerabilities. "
    "Always verify applicability and report provenance."
)
