# Agentic AI DevSecOps & Supply Chain Security Pipeline

A security-focused CI/CD project that brings application testing, vulnerability scanning, SBOM generation, artifact signing, policy checks, and AI-assisted security analysis into a GitHub Actions workflow.

The goal is to make security evidence available throughout the software delivery lifecycle and to prevent release/deployment decisions from relying on unsigned or insufficiently verified artifacts.

> **Scope note:** This repository demonstrates a CI-integrated security pipeline and supporting evidence dashboard. It is not a claim that every finding is eliminated or that a production Kubernetes admission controller/CNAPP has been deployed. See [Implementation boundaries](#implementation-boundaries).

## Contents

- [Project objectives and four-week plan](#project-objectives-and-four-week-plan)
- [Architecture and pipeline flow](#architecture-and-pipeline-flow)
- [Tools and why they are used](#tools-and-why-they-are-used)
- [Week-by-week implementation](#week-by-week-implementation)
- [AI-assisted security analysis](#ai-assisted-security-analysis)
- [Supply-chain integrity and deployment policy](#supply-chain-integrity-and-deployment-policy)
- [Dashboard and evidence](#dashboard-and-evidence)
- [Run locally](#run-locally)
- [Configuration and secrets](#configuration-and-secrets)
- [Validation and demonstration](#validation-and-demonstration)
- [Implementation boundaries](#implementation-boundaries)
- [Repository layout](#repository-layout)
- [Further documentation](#further-documentation)

## Project objectives and four-week plan

| Phase | Objective | Implemented project capabilities |
|---|---|---|
| Week 1 | Harden CI/CD and establish software inventory and signing | GitHub Actions, least-privilege workflow permissions, tests, secret and code scanning, Syft/CycloneDX SBOM, Cosign/Sigstore |
| Week 2 | Add intelligent alert handling and zero-trust policy checks | Deterministic vulnerability triage, optional OpenAI enrichment, OPA policy evaluation using supply-chain evidence |
| Week 3 | Make security checks change-aware and cover infrastructure | PR change-aware security-test drafting, Checkov Dockerfile/GitHub Actions/Terraform scanning, Dependabot update PRs, ZAP Baseline passive scan |
| Week 4 | Consolidate evidence and validate supply-chain controls | Streamlit evidence dashboard, automated CI artifact collection, SBOM audit, signed provenance, OPA policy tests and synthetic offline red-team scenario |

## Architecture and pipeline flow

The main workflow is defined in `.github/workflows/ci.yml`. A typical run follows this high-level sequence:

1. A push, pull request, or manually dispatched workflow starts CI.
2. GitHub Actions checks out the source and configures the required runtime.
3. Secret scanning, Python tests, static analysis, and IaC checks run.
4. The container is built and checked for vulnerabilities and hardening expectations.
5. Syft generates a CycloneDX SBOM describing the image contents.
6. SBOM structure and metadata are audited; Grype analyzes the SBOM for known vulnerabilities.
7. Cosign signs the SBOM using the workflow's OIDC identity, and verification checks the signature.
8. Build provenance is generated and verified.
9. OPA evaluates deployment evidence and policy conditions.
10. Security reports and supporting evidence are collected for later review in the dashboard.

The exact job order and conditions are authoritative in the workflow file. Some optional or report-only steps do not block a run.

## Tools and why they are used

| Tool | Role | Why it is included |
|---|---|---|
| GitHub Actions | CI/CD orchestration | Runs repeatable checks on pushes and pull requests |
| Gitleaks | Secret scanning | Detects credentials and secrets accidentally committed to source |
| pytest | Automated tests | Checks application and security-related regression behavior |
| Bandit | Python SAST | Finds common security issues in Python code |
| Checkov | IaC and configuration scanning | Checks supported Dockerfile, GitHub Actions, and Terraform configuration |
| Trivy | Container scanning | Finds known vulnerabilities and configuration issues in container images |
| Syft | SBOM generation | Creates a machine-readable inventory of image packages and components |
| Grype | SBOM vulnerability scanning | Matches inventory components against vulnerability data |
| Cosign / Sigstore | Artifact signing and verification | Provides cryptographic evidence of artifact identity and signing workflow |
| SLSA provenance tooling | Build provenance | Records build-origin information for supply-chain verification |
| Open Policy Agent (OPA) | Policy evaluation | Applies explicit rules to supplied deployment and provenance evidence |
| OpenAI API | Optional AI enrichment | Produces advisory explanations for security findings and test drafts |
| Dependabot | Dependency update automation | Opens dependency update pull requests for review |
| OWASP ZAP Baseline | Passive web scan | Performs baseline passive checks against an isolated test application |
| Streamlit | Evidence dashboard | Presents collected security artifacts in one review interface |

## Week-by-week implementation

### Week 1 — Hardened CI/CD, SBOM and signing

**Purpose:** Establish a repeatable pipeline and create traceable software inventory and artifact integrity evidence.

Implemented controls:

- GitHub Actions workflow with explicitly scoped permissions for the tasks that require them.
- Automated Python test execution with pytest.
- Gitleaks secret scanning and Bandit static analysis.
- Container build and publication to GitHub Container Registry (GHCR).
- Trivy and Grype vulnerability analysis.
- Syft CycloneDX SBOM generation.
- Cosign/Sigstore signing and verification of the SBOM using GitHub Actions OIDC identity.
- Container hardening checks, including non-root execution and runtime restrictions.

**How to review it:** Open `.github/workflows/ci.yml` and inspect the successful Actions run. Review the SBOM, Grype report, and Cosign verification output in the run artifacts/logs.

### Week 2 — AI-assisted triage and OPA policy

**Purpose:** Make scanner output easier to prioritize while ensuring deployment decisions are governed by explicit policy.

Implemented controls:

- Deterministic triage preserves scanner severity and produces structured summaries.
- Optional OpenAI enrichment adds advisory explanations when `OPENAI_API_KEY` is configured.
- OPA evaluates supplied image, signature, provenance, and vulnerability evidence against repository policy.
- Policy tests exercise allowed and rejected evidence cases.

**How to review it:** Inspect the triage scripts and generated reports, then inspect `policies/deployment.rego` and the OPA workflow/test output. AI enrichment is optional; deterministic triage remains available without an API key.

### Week 3 — Change-aware testing, IaC and dependency updates

**Purpose:** Relate security test planning to code changes and extend scanning beyond application source.

Implemented controls:

- Change-aware security-test planning based on pull-request changes.
- AI-assisted security-test drafts generated from bounded PR diffs for human review.
- Checkov scans supported Dockerfile, GitHub Actions, and Terraform configurations.
- Dependabot configuration creates dependency update pull requests on its configured schedule.
- OWASP ZAP Baseline runs passive checks against an isolated test application.

**How to review it:** Inspect the generated test-plan/test-draft artifacts, Checkov report, Dependabot configuration and PRs, and ZAP report. Review and test dependency update PRs before merging them.

### Week 4 — Dashboard, audit and resilience validation

**Purpose:** Consolidate evidence and test whether policy rejects untrusted supply-chain inputs.

Implemented controls:

- Streamlit dashboard for collected security evidence.
- Automated collection of CI artifacts.
- SBOM structural and metadata audit output.
- Signed provenance generation/verification.
- OPA policy checks and a synthetic offline red-team scenario that exercises rejection of untrusted dependency evidence.
- Local dashboard capability to invoke Cosign verification for the SBOM signature.

**How to review it:** Run the dashboard locally, inspect the collected SBOM and reports, and review the OPA test evidence. The red-team scenario is a controlled policy simulation, not an actual compromise of a third-party dependency.

## AI-assisted security analysis

The project uses two complementary paths:

1. **Deterministic triage:** Converts scanner findings into structured summaries while retaining the original scanner severity. It does not silently dismiss findings.
2. **Optional AI enrichment:** When configured, the OpenAI API can add explanatory context to findings. This output is advisory and does not replace scanner results or policy decisions.

The project also generates security-test drafts based on pull-request changes. These drafts are intended for developer review and are not automatically executed as trusted tests.

### Enable optional OpenAI enrichment

1. Create an API key through the provider's official account interface.
2. Add it to the GitHub repository as an Actions secret named `OPENAI_API_KEY`.
3. Do not commit the key to the repository, source files, workflow YAML, or reports.
4. Run the workflow on a controlled test branch or pull request.
5. Confirm the AI enrichment step and its output artifact in the Actions run.
6. Review the generated output; do not treat it as an authoritative vulnerability verdict.

If the secret is not configured, the optional AI step is skipped and deterministic triage remains available. Do not claim a live AI run unless the Actions evidence confirms that the enrichment step executed.

## Supply-chain integrity and deployment policy

### SBOM

Syft generates a CycloneDX inventory for the built image. The audit checks SBOM structure and selected metadata. Grype scans the SBOM against its vulnerability database and emits a machine-readable report.

Common evidence paths include:

- `reports/sbom.cyclonedx.json`
- `reports/grype-report.json`
- `reports/grype-sqlite-final.json` (when produced by the relevant workflow/local validation)
- SBOM audit JSON and Markdown outputs

Artifact availability depends on the workflow run and its artifact-upload conditions; use the actual run artifacts as the source of truth.

### Cosign and provenance

Cosign signs the SBOM using the GitHub Actions OIDC identity and verifies the resulting signature. The pipeline also creates and verifies build provenance evidence. This helps reviewers validate who/what identity produced an artifact and whether the evidence matches the expected workflow.

### OPA

The Rego policy in `policies/deployment.rego` evaluates the evidence supplied to it. The CI policy gate is intended to reject missing or failing required evidence rather than accept an unverified artifact.

This is a CI policy enforcement demonstration. Do not describe it as a live cluster admission controller unless a separate Kubernetes admission integration has been deployed and verified.

## Dashboard and evidence

The Streamlit dashboard is located in `dashboard/app.py`. It presents collected security artifacts, including vulnerability and SBOM evidence. The dashboard also provides a local action to independently invoke Cosign verification for the SBOM signature.

Start it from the repository root after installing the development requirements:

```bash
python -m streamlit run dashboard/app.py
```

Then open the local Streamlit address printed by the command (normally `http://localhost:8501`).

The dashboard depends on the expected report files being available. CI artifact collection and local report generation may produce different sets of files; missing artifacts should be shown as unavailable rather than assumed to be clean.

## Run locally

### Prerequisites

- Git
- Python version compatible with `requirements-dev.txt`
- Docker Engine/Desktop for container build and run
- Optional: Syft, Grype, Trivy, Cosign, Checkov, and OPA for corresponding local checks

### Clone and install

```bash
git clone https://github.com/DhanushAchar-10/agentic-ai-devsecops-pipeline.git
cd agentic-ai-devsecops-pipeline

python -m venv .venv
source .venv/bin/activate

python -m pip install --upgrade pip
pip install -r requirements-dev.txt
```

On Windows PowerShell, activate the environment with:

```powershell
.venv\Scripts\Activate.ps1
```

### Run core checks

```bash
python scripts/health_check.py
python -m pytest -v
bandit -r scripts
```

Run other scanners using their installed CLI and the same configuration/arguments as the workflow. The workflow remains the authoritative reference for CI behavior.

### Build and run the container

```bash
docker build -t devsecops-app:local .
docker run --rm devsecops-app:local
```

Expected health-check output:

```text
DevSecOps pipeline environment is ready
```

### Start the dashboard

```bash
python -m streamlit run dashboard/app.py
```

## Configuration and secrets

- Keep local environment files such as `.env` out of version control.
- Store CI credentials only as appropriately scoped GitHub Actions secrets.
- The optional AI integration uses `OPENAI_API_KEY`; the core security pipeline should remain usable without it.
- Do not place API keys, private signing material, access tokens, or production credentials in test fixtures or reports.
- Review the workflow's `permissions` block whenever adding a new GitHub Actions integration. Grant only the permissions required by that job.

## Validation and demonstration

For a project demonstration, use a real successful GitHub Actions run and its retained artifacts rather than screenshots or copied output without provenance.

Suggested walkthrough:

1. Open the repository and show the workflow file and its trigger/permissions.
2. Open a successful Actions run and show the test, secret scan, Bandit, IaC, and container scan results.
3. Open the CycloneDX SBOM and explain what component inventory it records.
4. Show Grype findings and explain that vulnerability matches need applicability and fix-availability assessment.
5. Show Cosign verification and the workflow identity/issuer in the logs.
6. Show provenance and OPA policy test results.
7. Show deterministic triage. If AI enrichment has been enabled and verified, show its advisory output separately.
8. Show the generated security-test draft and explain that a reviewer must validate and execute suitable tests.
9. Show Checkov/Terraform and ZAP reports, explaining their configured scope.
10. Open the dashboard and inspect the evidence it has collected.

The final validation and handover record is available in [docs/FINAL_VALIDATION_AND_HANDOVER.md](docs/FINAL_VALIDATION_AND_HANDOVER.md).

## Implementation boundaries

The following boundaries are important when presenting project results:

- **AI:** OpenAI enrichment is optional and requires `OPENAI_API_KEY`. Deterministic triage works without it. Do not claim a trained model or quantified false-positive reduction without separate evaluation evidence.
- **AI-generated tests:** Generated security tests are drafts for human review; they are not automatically executed as a trusted DAST suite.
- **DAST:** OWASP ZAP Baseline is a passive scan against an isolated test application. It is not a full authenticated or active DAST assessment.
- **IaC:** Terraform is statically scanned. The project does not apply Terraform to a cloud account.
- **Checkov:** The current integration is report-only/non-blocking (`soft_fail: true`); findings should be reviewed and remediated.
- **Red team:** The supply-chain red-team scenario is a synthetic offline OPA policy simulation, not a live compromised dependency injection.
- **OPA:** The demonstrated enforcement is in CI using supplied evidence; it is not proof of a deployed Kubernetes admission controller.
- **Dashboard:** The Streamlit application is a project security-evidence dashboard, not a full commercial CNAPP.
- **SBOM audit:** Structural and metadata checks do not prove that every component is inventoried or establish legal license compliance.
- **Vulnerabilities:** A green CI run means configured blocking checks passed. It does not prove the image or application has zero vulnerabilities.

## Container security and SQLite work

The project also includes container hardening and targeted SQLite FTS5 security backport work. The container configuration includes a non-root application user, OCI metadata labels, and compatibility checks for read-only filesystem and `no-new-privileges` runtime restrictions.

The SQLite work documents targeted fixes for CVE-2026-154739 and CVE-2026-154740 and includes regression testing. See the detailed assessment and backport documents before making claims about affected-version applicability or package coverage:

- [SQLite Vulnerability Assessment](docs/sqlite-vulnerability-assessment.md)
- [SQLite Security Backports](docs/sqlite-security-backports.md)
- [Python Runtime CVE Assessment](docs/security/python-cve-assessment.md)

## Repository layout

```text
.
├── .github/
│   ├── workflows/
│   │   └── ci.yml
│   └── dependabot.yml
├── dashboard/
│   ├── app.py
│   └── data_loader.py
├── docs/
│   ├── architecture/
│   ├── security/
│   ├── FINAL_VALIDATION_AND_HANDOVER.md
│   ├── sqlite-security-backports.md
│   └── sqlite-vulnerability-assessment.md
├── policies/
│   └── deployment.rego
├── reports/                 # generated/collected evidence; availability varies by run
├── scripts/
├── tests/
├── Dockerfile
├── requirements-dev.txt
└── README.md
```

## Further documentation

- [Final validation and handover](docs/FINAL_VALIDATION_AND_HANDOVER.md)
- [Pipeline architecture](docs/architecture/devsecops-architecture.md)
- [SQLite vulnerability assessment](docs/sqlite-vulnerability-assessment.md)
- [SQLite security backports](docs/sqlite-security-backports.md)
- [Python runtime CVE assessment](docs/security/python-cve-assessment.md)

## License

This project is licensed under the MIT License.
