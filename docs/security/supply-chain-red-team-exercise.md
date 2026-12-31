# Controlled supply-chain resilience exercise

## Safety boundary

This is a benign, offline policy-validation exercise. It does not compromise a
real dependency, contact a package registry, execute untrusted package code, or
modify a production image.

## Scenario

A fixture represents an untrusted dependency artifact whose signature or build
provenance is absent. The expected result is a policy denial. The fixture is
synthetic and must never be used as a real package.

## Validation

Run the OPA policy tests:

```bash
docker run --rm -v "$PWD/policies:/policies:ro" openpolicyagent/opa:1.4.2 test /policies -v
```

The policy tests cover unsigned images, unverified provenance, high-severity
vulnerabilities, and missing vulnerability counts. A successful test run proves
the policy rejects those synthetic evidence states; it does not prove that all
possible supply-chain attacks are prevented.

## Evidence

Retain the OPA test output and the CI run URL in the final project audit
package. Record the exercise as a policy simulation, not a live compromise.
