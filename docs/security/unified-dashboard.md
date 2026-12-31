# Unified security dashboard

The Streamlit dashboard consolidates local copies of CI evidence from the pipeline:
CycloneDX SBOM, Grype, Trivy, deterministic triage, Checkov, OWASP ZAP Baseline,
and the OPA deployment decision. It also reports whether Cosign and provenance
verification evidence files are present.

## Run locally

```bash
python -m pip install -r requirements-dev.txt
python -m streamlit run dashboard/app.py
```

## Load CI evidence

Download artifacts from the same GitHub Actions run/commit and extract the
individual files into the repository's `reports/` directory using these names:

| Artifact contents | Local filename |
|---|---|
| CycloneDX SBOM | `sbom.cyclonedx.json` |
| Grype report | `grype-report.json` |
| Trivy report | `trivy-report.json` |
| Checkov report | `checkov-report.json` |
| ZAP JSON report | `zap-baseline-report.json` |
| Agentic triage JSON | `agentic-triage.json` |
| OPA decision text | `opa-deployment-decision.txt` |
| SBOM signature bundle | `sbom.sigstore.json` |
| Image signature verification | `cosign-image-verification.json` |
| Provenance verification | `provenance-verification.json` |

The OPA and published-image verification artifacts are produced on pushes to
`main`; they may not exist for pull-request runs. Missing files are shown as
unavailable and are never treated as a passing result.

## Scope and limitations

- The dashboard is a local evidence viewer. It does not call GitHub Actions,
  download artifacts, re-run scanners, or independently verify Cosign signatures.
- Compare artifacts from the same workflow run and commit. The dashboard does
  not infer that reports from different runs describe the same image.
- Checkov currently scans the Dockerfile and GitHub Actions workflow.
- ZAP Baseline performs passive checks against the isolated local test app; it
  is not a full active DAST assessment.
- AI triage is deterministic and advisory; it does not auto-dismiss findings.
- OPA's recorded decision is displayed as evidence; the dashboard does not
  re-evaluate policy or replace the CI enforcement gate.
