# SQLite FTS5 Security Backports

## 1. Overview

This document describes the investigation, local security backports,
packaging, integration, and validation of SQLite FTS5 security changes
in the Agentic AI DevSecOps Pipeline.

The project uses SQLite 3.54.1 with locally backported FTS5 changes.

## 2. Target vulnerabilities

The investigation focused on:

- CVE-2026-154739
- CVE-2026-154740

These vulnerabilities were investigated in the SQLite FTS5 component.

The project applied corresponding upstream security changes to its
local SQLite 3.54.1 source tree.

## 3. Security backports

The combined patch is maintained at:

`docker/sqlite/sqlite-fts5-final.patch`

The patch modifies five source files:

- ext/fts5/fts5Int.h
- ext/fts5/fts5_buffer.c
- ext/fts5/fts5_config.c
- ext/fts5/fts5_expr.c
- ext/fts5/fts5_index.c

The changes include additional buffer bounds checks, safer position-list
padding, page-size validation, and FTS5 deletion-state handling.

## 4. Custom Alpine package

A locally built Alpine APK was created:

- Package: sqlite-libs
- SQLite version: 3.54.1
- Package revision: r3
- Architecture: x86_64
- Description: SQLite library with FTS5 security backports

Package file:

`docker/sqlite/build/sqlite-libs-3.54.1-r3.apk`

This is a locally built package, not an official Alpine security release.

## 5. Docker integration

The Dockerfile installs the custom APK and its public verification key.

The application container also uses:

- A dedicated non-root user.
- A read-only runtime configuration in CI.
- The no-new-privileges security option.
- Restricted application file permissions.

## 6. Regression testing

The patched SQLite source was tested using six FTS5 test suites.

Reported results:

- Total tests passed: 11,037
- Failed tests: 0
- Memory leak reports: 0 across the six suites

An additional Python SQLite FTS5 functional test passed.

These results provide regression-test evidence for the local changes.
They do not independently prove the absence of every possible exploit.

## 7. Grype vulnerability scan

The latest local Grype scan reported:

- Total vulnerability findings: 15
- SQLite findings: 0
- Target CVE-2026-154739: not detected
- Target CVE-2026-154740: not detected
- HIGH findings: 0

The remaining findings were associated with Python.

Scanner non-detection is not, by itself, proof that a vulnerability
has been eliminated. The custom patch and package should be evaluated
alongside source review and regression-test evidence.

## 8. CI/CD integration

The GitHub Actions workflow builds the Docker image and performs
container security checks.

The pipeline includes:

- Trivy container scanning.
- Grype SBOM vulnerability scanning.
- SBOM generation using Syft.
- SBOM signing and verification using Cosign.
- Container security configuration checks.

## 9. Security considerations

The custom SQLite package is maintained locally.

Future maintenance should include:

- Monitoring upstream SQLite security updates.
- Reviewing new FTS5 security advisories.
- Rebuilding the package when required.
- Re-running regression tests after source changes.
- Re-scanning the final container image.

## 10. Conclusion

This work demonstrates a software supply-chain security workflow
that investigates dependency vulnerabilities, applies local source
backports, builds a custom Alpine package, integrates it into a
container, and validates the resulting image through automated
security testing.
