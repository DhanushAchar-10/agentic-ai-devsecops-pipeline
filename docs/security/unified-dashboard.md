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

Authenticate GitHub CLI (`gh auth login`), then run the automated collector
from the repository root:

```bash
python scripts/download_ci_artifacts.py
```

It selects the latest completed successful `ci.yml` run on `main`, downloads
its artifacts, and places recognized report files into `reports/`. It also
writes `reports/ci-artifact-manifest.json` with the run ID and commit SHA.
The dashboard displays this source identity. See
`docs/security/automated-artifact-collection.md` for details.

For manual collection, download artifacts from the same GitHub Actions run
and extract the individual files into the repository's `reports/` directory
using these names:

| Artifact contents | Local filename |
|---|---|
| CycloneDX SBOM | `sbom.cyclonedx.json` |
| SBOM audit JSON | `sbom-audit.json` |
| SBOM audit Markdown | `sbom-audit.md` |
| Optional AI triage enrichment | `ai-triage-enrichment.json` |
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

- The downloader uses the GitHub API with a short-lived token supplied by the user; the dashboard remains a local evidence viewer. The dashboard can independently run `cosign verify-blob` against the local SBOM and bundle when Cosign is installed.
- Compare artifacts from the same workflow run and commit. The dashboard does
  not infer that reports from different runs describe the same image.
- Checkov scans Dockerfile, GitHub Actions, and the repository's Terraform security-baseline fixture. The fixture is static validation only; Terraform is not applied.
- ZAP Baseline performs passive checks against the isolated local test app; it
  is not a full active DAST assessment.
- Deterministic triage always runs. When `OPENAI_API_KEY` is configured, optional OpenAI enrichment adds explanations, impact, remediation, and evidence gaps. AI output remains advisory and cannot change severity or dismiss findings.
- OPA's recorded decision is displayed as evidence; the dashboard does not
  re-evaluate policy or replace the CI enforcement gate.

## SBOM signature verification

The Supply chain tab has a **Verify SBOM signature with Cosign** control. It
runs the local verifier using the expected GitHub Actions workflow identity.
A missing Cosign binary, missing files, or failed verification is reported as
unavailable/failed, never as a pass.

## AI triage

Deterministic triage remains mandatory. If the repository secret
`OPENAI_API_KEY` is configured, CI additionally runs
`scripts/ai_triage_enrichment.py`. AI output is advisory only; findings are
never automatically dismissed and human review remains required.

## SBOM audit

CI runs `scripts/sbom_audit.py` after generating the CycloneDX SBOM and uploads
JSON and Markdown audit reports. The audit flags duplicate BOM references and
counts missing package URLs, hashes, and license metadata for review.
