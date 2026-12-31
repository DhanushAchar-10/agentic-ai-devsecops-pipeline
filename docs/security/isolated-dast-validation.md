# Isolated DAST validation

The CI workflow starts `scripts/dast_test_app.py`, a small standard-library HTTP
test target bound to `127.0.0.1:8080`. OWASP ZAP Baseline performs passive
checks against this local target only. The test app is not a production service
and must not be exposed to a public network.

The app provides `/`, `/health`, and `/search?q=...`. It escapes reflected
query text and returns basic browser security headers. Unit tests verify these
behaviors before the DAST step.

The initial ZAP integration is report-only: its exit status is recorded, and
JSON/HTML reports are uploaded for review. This avoids making an unreviewed
baseline a blocking security gate. ZAP Baseline uses passive checks and does
not perform active attack testing. Findings must be reviewed before any policy
threshold is made blocking.
