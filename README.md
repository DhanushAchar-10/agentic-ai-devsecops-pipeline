# Agentic AI DevSecOps Pipeline

An AI-powered DevSecOps CI/CD pipeline focused on application security, container hardening, and software supply-chain security.

## Project Features

- Automated testing with pytest
- Secret detection with Gitleaks
- Static application security testing with Bandit
- Docker image hardening and non-root execution
- Container vulnerability scanning with Trivy
- Software Bill of Materials (SBOM) generation with Syft
- SBOM signing and verification with Cosign
- Dependency vulnerability scanning with Grype
- AI-assisted security analysis and reporting
- GitHub Container Registry (GHCR) publishing
- SQLite FTS5 security backports and regression testing

## Architecture

See the [DevSecOps Pipeline Architecture](docs/architecture/devsecops-architecture.md).

## SQLite Security Work

- [SQLite Vulnerability Assessment](docs/sqlite-vulnerability-assessment.md)
- [SQLite Security Backports](docs/sqlite-security-backports.md)

## CI/CD

The pipeline is automated using GitHub Actions. Security checks and quality gates run as part of the workflow.

## Container Image

The project builds a hardened Docker image and publishes it to GitHub Container Registry (GHCR).

## License

MIT
