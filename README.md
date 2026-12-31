# Agentic AI DevSecOps Pipeline

An AI-powered DevSecOps CI/CD pipeline focused on automated security testing, container hardening, vulnerability management, and software supply-chain security.

This project integrates security checks into the CI/CD lifecycle and includes custom SQLite FTS5 security backports to address identified vulnerabilities.

## Project Features

- Automated application testing using pytest
- Secret scanning using Gitleaks
- Static application security testing using Bandit
- Infrastructure-as-Code and CI workflow scanning using Checkov (Dockerfile and GitHub Actions)
- Container vulnerability scanning using Trivy
- Dependency and vulnerability analysis using Grype
- Software Bill of Materials (SBOM) generation using Syft
- SBOM signing and verification using Cosign
- Docker image hardening and non-root execution
- Read-only container and privilege-restriction testing
- AI-assisted security analysis and reporting
- GitHub Actions CI/CD automation
- GitHub Container Registry (GHCR) image publishing
- Custom SQLite FTS5 security backports and regression testing

## Architecture

The pipeline automates application validation and security checks before publishing the container image.

See the [DevSecOps Pipeline Architecture](docs/architecture/devsecops-architecture.md).

## Security Pipeline

| Security stage | Tool | Purpose |
|---|---|---|
| Automated testing | pytest | Application test execution |
| Secret scanning | Gitleaks | Detect exposed secrets |
| Static analysis | Bandit | Identify Python security issues |
| Container scanning | Trivy | Detect container vulnerabilities |
| Dependency scanning | Grype | Analyze package vulnerabilities |
| SBOM generation | Syft | Generate CycloneDX inventory |
| SBOM signing | Cosign | Sign and verify SBOM |
| Container publishing | GHCR | Publish versioned container images |

GitHub Actions runs the configured security checks and quality gates automatically.

**Checkov IaC scanning:** Checkov scans the repository Dockerfile and GitHub Actions workflow definitions and uploads a JSON report as a CI artifact. The initial integration is report-only (`soft_fail: true`) so existing findings can be reviewed and remediated before introducing a blocking IaC policy gate.

**Grype enforcement:** The CycloneDX SBOM is scanned with Grype v0.124.0 and the repository VEX file. The Grype database is cached to reduce unnecessary downloads while still allowing database updates. The scan includes fixed and unfixed findings, disables automatic CPE generation, and keeps the High severity threshold blocking (fail-build: true). The JSON report is uploaded as a required artifact, including when the scan finds blocking vulnerabilities.

**Optional AI reporting:** A deterministic security summary is generated from the Trivy JSON report on every successful scan path. OpenAI explanations are an optional enrichment: they run only when OPENAI_API_KEY is configured and cannot fail the security pipeline. If the key is absent or the AI request fails, the baseline security summary is still uploaded. AI reporting is informational and is not a security quality gate.

Workflow: `.github/workflows/ci.yml`

## SQLite FTS5 Security Backports

This project includes a custom SQLite security backport based on SQLite 3.54.1.

The work addresses two targeted vulnerabilities:

- CVE-2026-154739
- CVE-2026-154740

The implementation includes FTS5 source-level security changes, bounds checks, validation improvements, and regression testing.

**Test evidence:** 11,037 tests passed across six FTS5 test suites in the reported test run.

Documentation:

- [SQLite Vulnerability Assessment](docs/sqlite-vulnerability-assessment.md)
- [SQLite Security Backports](docs/sqlite-security-backports.md)

The custom Alpine package is `sqlite-libs-3.54.1-r3`.

## Container Security

The Docker image includes:

- Python 3.12 runtime
- Custom SQLite 3.54.1 package
- Non-root application user (`appuser`)
- OCI image metadata labels
- Read-only filesystem compatibility
- `no-new-privileges` runtime compatibility

The published image was tested for Python and SQLite runtime versions, FTS5 functionality, non-root execution, and container hardening.

## Published Container Image

The project publishes its container image to GitHub Container Registry.

**Image:**

`ghcr.io/dhanushachar-10/agentic-ai-devsecops-pipeline`

**Verified commit tag:**

`499651d4148052a03d2db854563c43f41f4c7d17`

Pull the image:

```bash
docker pull ghcr.io/dhanushachar-10/agentic-ai-devsecops-pipeline:499651d4148052a03d2db854563c43f41f4c7d17
```

Run the container:

```bash
docker run --rm ghcr.io/dhanushachar-10/agentic-ai-devsecops-pipeline:499651d4148052a03d2db854563c43f41f4c7d17
```

Expected output:

```text
DevSecOps pipeline environment is ready
```

## Software Supply-Chain Security

The pipeline generates a CycloneDX SBOM and signs it using Cosign.

The SBOM signature was successfully verified using the GitHub Actions OIDC identity.

Security evidence includes:

- `reports/sbom.cyclonedx.json`
- `reports/sbom.sigstore.json`
- `reports/grype-report.json`
- `reports/grype-sqlite-final.json`

## Python Vulnerability Assessment

The final Grype report identified 15 Python-related findings through CPE matching.

CPE matches alone do not establish whether a vulnerability is applicable to the installed runtime. Individual affected-version ranges and platform conditions require assessment.

See the [Python Runtime CVE Assessment](docs/security/python-cve-assessment.md).

## Repository Structure

```text
.
├── .github/
│   └── workflows/
│       └── ci.yml
├── docker/
│   └── sqlite/
├── docs/
│   ├── architecture/
│   ├── security/
│   ├── sqlite-security-backports.md
│   └── sqlite-vulnerability-assessment.md
├── reports/
├── scripts/
├── tests/
├── Dockerfile
├── requirements-dev.txt
└── README.md
```

## Running Locally

Clone the repository:

```bash
git clone https://github.com/DhanushAchar-10/agentic-ai-devsecops-pipeline.git
cd agentic-ai-devsecops-pipeline
```

Create and activate a Python virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate
```

Install development dependencies:

```bash
pip install -r requirements-dev.txt
```

Run automated tests:

```bash
pytest -v
```

Build the Docker image:

```bash
docker build -t devsecops-app:local .
```

Run the container:

```bash
docker run --rm devsecops-app:local
```

## License

This project is licensed under the MIT License.