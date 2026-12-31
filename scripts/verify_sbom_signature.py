"""Independently verify a CycloneDX SBOM bundle with Cosign."""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess  # nosec B404 - fixed Cosign executable and argv; no shell.
from pathlib import Path


def verify(sbom: Path, bundle: Path, identity: str, issuer: str) -> dict[str, str | bool]:
    executable = shutil.which("cosign")
    if executable is None:
        raise RuntimeError("Cosign is not installed; signature status is unknown")
    if not sbom.is_file() or not bundle.is_file():
        raise FileNotFoundError("Both the SBOM and its Cosign bundle are required")
    command = [
        executable, "verify-blob", str(sbom), "--bundle", str(bundle),
        "--certificate-identity", identity, "--certificate-oidc-issuer", issuer,
    ]
    result = subprocess.run(command, capture_output=True, text=True, timeout=60, check=False)  # nosec B603 - fixed executable, no shell.
    return {
        "verified": result.returncode == 0,
        "status": "verified" if result.returncode == 0 else "verification_failed",
        "identity": identity,
        "issuer": issuer,
        "details": (result.stdout + result.stderr)[-4000:],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sbom", type=Path, required=True)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--identity", required=True)
    parser.add_argument("--issuer", default="https://token.actions.githubusercontent.com")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    try:
        result = verify(args.sbom, args.bundle, args.identity, args.issuer)
        rendered = json.dumps(result, indent=2) + "\n"
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(rendered, encoding="utf-8")
        print(rendered, end="")
        if not result["verified"]:
            raise SystemExit(1)
    except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
