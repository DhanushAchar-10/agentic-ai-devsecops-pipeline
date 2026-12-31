# Final Project Validation and Handover

## Project
Agentic AI DevSecOps & Supply Chain Security Pipeline

This document records the implemented scope, validation evidence, and remaining operator actions. It intentionally distinguishes implemented capabilities from optional or simulated capabilities.

## Implemented security controls

- GitHub Actions CI with least-privilege workflow permissions and security checks.
- Gitleaks, Bandit, pytest, Trivy, Grype, and Checkov scanning.
- Docker image build and GHCR publishing workflow.
- Syft CycloneDX SBOM generation and structural/metadata audit.
- Cosign/Sigstore artifact signing and verification.
- SLSA provenance generation/verification and OPA deployment policy enforcement.
- Deterministic security alert triage; scanner severity is preserved and findings are not automatically dismissed.
- Optional OpenAI triage enrichment with bounded, advisory-only output.
- AI-assisted pytest security-test drafting from bounded PR diffs. Drafts are not automatically executed and require human review.
- Terraform static scanning through Checkov and a non-applied security baseline fixture.
- Synthetic offline OPA policy test for rejecting untrusted dependency evidence.
- OWASP ZAP Baseline passive scan against an isolated test application.
- Streamlit dashboard and CI artifact collection for security evidence.
- Local dashboard action to independently verify the SBOM signature with Cosign.

## Validation evidence

The final capability PR (#22) was merged into `main` after its GitHub Actions run #106 completed successfully. The run included successful Python tests, Bandit, Checkov, ZAP Baseline, container checks, Trivy, deterministic triage, SBOM audit, Cosign SBOM signing/verification, and Grype.

PR: https://github.com/DhanushAchar-10/agentic-ai-devsecops-pipeline/pull/22
Run #106: https://github.com/DhanushAchar-10/agentic-ai-devsecops-pipeline/actions/runs/52948067351

The post-merge main workflow was separately reported green by the repository owner. Retain the corresponding Actions run as the release evidence for the final demonstration.

## Optional AI setup

The AI enrichment workflow is optional and non-blocking. To enable it:

1. Add an Actions repository secret named `OPENAI_API_KEY`.
2. Use a key scoped for this project and follow the provider's usage limits.
3. Run the workflow on a test branch or controlled test PR.
4. Confirm the AI enrichment artifact is produced.
5. Review the output manually. It is advisory and must not override scanner severity or policy decisions.

If the secret is absent, the deterministic triage remains available and the optional AI step is skipped. Do not claim live AI execution unless a run shows the enrichment step completed and its artifact exists.

## Final demonstration checklist

- [ ] Show a successful CI run on `main`.
- [ ] Open the generated CycloneDX SBOM and SBOM audit JSON/Markdown artifacts.
- [ ] Show Cosign signature verification and the expected GitHub Actions identity/issuer.
- [ ] Show OPA policy tests and explain that deployment decisions fail closed on missing required evidence.
- [ ] Show deterministic triage output and explain that AI enrichment is optional.
- [ ] If `OPENAI_API_KEY` is configured, show one successful AI enrichment run and review its output.
- [ ] Show the generated security-test draft and explain that it is review-only, not automatically executed.
- [ ] Show Checkov Terraform findings for the fixture; do not apply the fixture to a cloud account.
- [ ] Explain that the supply-chain red-team case is a synthetic offline policy simulation, not a live dependency compromise.
- [ ] Explain that ZAP is a passive baseline scan, not authenticated or active DAST.
- [ ] Open the Streamlit dashboard and verify the evidence artifacts and SBOM signature independently.

## Scope limitations and accurate claims

- AI enrichment requires the optional `OPENAI_API_KEY` secret and was skipped in the recorded PR #22 run because it was not configured.
- AI-generated tests are drafts; they are not automatically executed.
- Terraform is statically scanned; no cloud infrastructure is provisioned.
- The supply-chain exercise is a synthetic policy test; no real dependency was compromised.
- ZAP Baseline is passive scanning; it does not replace a full authenticated DAST program.
- The dashboard is a project evidence dashboard, not a full commercial CNAPP platform.
- SBOM audit checks structure and metadata gaps; it does not prove complete inventory accuracy or legal license compliance.

## Suggested local verification

Run from the repository root in an isolated development environment:

```bash
python -m pytest -q
bandit -r scripts
checkov -d . --framework dockerfile,github_actions,terraform
python scripts/sbom_audit.py --help
```

Use the actual workflow-generated SBOM and report paths when running the audit tool. Follow the README and script help for exact arguments and environment setup.

## Release conclusion

The repository contains the core project implementation and supporting security evidence workflows. The optional live AI demonstration and the final human-reviewed end-to-end walkthrough are operator/demo tasks, not evidence that should be fabricated in CI documentation.
