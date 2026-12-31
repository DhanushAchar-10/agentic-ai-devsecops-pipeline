"""Download security evidence from the latest successful GitHub Actions run."""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

REPOSITORY = "DhanushAchar-10/agentic-ai-devsecops-pipeline"
REPORT_FILES = {
    "sbom.cyclonedx.json": "sbom.cyclonedx.json",
    "sbom.sigstore.json": "sbom.sigstore.json",
    "grype-report.json": "grype-report.json",
    "trivy-report.json": "trivy-report.json",
    "checkov-report.json": "checkov-report.json",
    "zap-baseline-report.json": "zap-baseline-report.json",
    "agentic-triage.json": "agentic-triage.json",
    "opa-deployment-decision.txt": "opa-deployment-decision.txt",
    "cosign-image-verification.json": "cosign-image-verification.json",
    "provenance-verification.json": "provenance-verification.json",
}


def select_successful_run(runs: list[dict[str, Any]], branch: str) -> dict[str, Any]:
    """Return the newest completed successful run on the requested branch."""
    for run in runs:
        if (
            run.get("headBranch") == branch
            and run.get("status") == "completed"
            and run.get("conclusion") == "success"
            and run.get("databaseId")
            and run.get("headSha")
        ):
            return run
    raise ValueError(f"No completed successful workflow run found for branch {branch!r}")


def copy_reports(download_dir: Path, reports_dir: Path) -> list[str]:
    """Copy only known report filenames from extracted artifact directories."""
    reports_dir.mkdir(parents=True, exist_ok=True)
    copied: list[str] = []
    for source_name, destination_name in REPORT_FILES.items():
        matches = sorted(download_dir.rglob(source_name))
        if not matches:
            continue
        # Prefer the explicitly uploaded signed-SBOM artifact if duplicate files exist.
        if source_name.startswith("sbom.") and len(matches) > 1:
            matches.sort(key=lambda path: ("signed-sbom-artifacts" not in path.parts, str(path)))
        shutil.copy2(matches[0], reports_dir / destination_name)
        copied.append(destination_name)
    return copied


def download_latest(repository: str, branch: str, reports_dir: Path) -> dict[str, Any]:
    """Use GitHub CLI authentication to download reports from one successful run."""
    result = subprocess.run(
        [
            "gh", "run", "list", "--repo", repository, "--workflow", "ci.yml",
            "--branch", branch, "--status", "success", "--limit", "20",
            "--json", "databaseId,headSha,headBranch,status,conclusion",
        ],
        check=True, capture_output=True, text=True,
    )
    run = select_successful_run(json.loads(result.stdout), branch)

    with tempfile.TemporaryDirectory(prefix="devsecops-artifacts-") as temp:
        download_dir = Path(temp)
        subprocess.run(
            ["gh", "run", "download", str(run["databaseId"]), "--repo", repository,
             "--dir", str(download_dir)],
            check=True, capture_output=True, text=True,
        )
        copied = copy_reports(download_dir, reports_dir)

    if not copied:
        raise RuntimeError(f"Workflow run {run['databaseId']} contained no recognized security reports")

    manifest = {
        "repository": repository,
        "workflow": "ci.yml",
        "branch": branch,
        "run_id": run["databaseId"],
        "commit_sha": run["headSha"],
        "status": run["status"],
        "conclusion": run["conclusion"],
        "files": copied,
    }
    reports_dir.mkdir(parents=True, exist_ok=True)
    (reports_dir / "ci-artifact-manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
    )
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", default=REPOSITORY)
    parser.add_argument("--branch", default="main")
    parser.add_argument("--output", type=Path, default=Path("reports"))
    args = parser.parse_args()
    manifest = download_latest(args.repository, args.branch, args.output)
    print(f"Downloaded {len(manifest['files'])} report files from run {manifest['run_id']}")
    print(f"Commit: {manifest['commit_sha']}")
    print(f"Output: {args.output.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
