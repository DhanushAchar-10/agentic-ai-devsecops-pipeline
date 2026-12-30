# Agentic AI DevSecOps Pipeline Architecture

## Architecture Diagram

```mermaid
flowchart TD
    A[Developer] --> B[GitHub Repository]
    B --> C[GitHub Actions CI/CD]

    C --> D[Automated Tests - pytest]
    C --> E[Secret Scanning - Gitleaks]
    C --> F[Static Analysis - Bandit]

    D --> G[Docker Image Build]
    E --> G
    F --> G

    G --> H[Hardened Docker Image]
    H --> I[Patched SQLite 3.54.1-r3]
    H --> J[Container Security Checks]

    J --> K[Trivy Vulnerability Scan]
    K --> L[HIGH/CRITICAL Quality Gate]

    L --> M[SBOM Generation - Syft]
    M --> N[SBOM Signing and Verification - Cosign]
    N --> O[SBOM Vulnerability Scan - Grype]

    O --> P[AI Security Analysis Report]
    P --> Q[Publish Image to GHCR]
    Q --> R[Published Image Security Scan]

    R --> S[Security Reports and CI Results]
```
