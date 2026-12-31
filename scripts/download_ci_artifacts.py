"""Download security evidence from the latest successful GitHub Actions run."""
from __future__ import annotations

import argparse
import io
import json
import os
import re
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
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
    "ai-triage-enrichment.json": "ai-triage-enrichment.json",
    "sbom-audit.json": "sbom-audit.json",
    "sbom-audit.md": "sbom-audit.md",
}
API_ROOT = "https://api.github.com"
ARTIFACT_HOST_SUFFIXES = (
    ".blob.core.windows.net",
    ".githubusercontent.com",
    ".actions.githubusercontent.com",
)


def _validate_https_url(url: str, *, allowed_host: str | None = None) -> str:
    """Accept HTTPS URLs only, restricted to GitHub or its artifact hosts."""
    parsed = urllib.parse.urlsplit(url)
    hostname = (parsed.hostname or "").lower()
    allowed = hostname == allowed_host if allowed_host else (
        hostname == "github.com"
        or any(hostname.endswith(suffix) for suffix in ARTIFACT_HOST_SUFFIXES)
    )
    if parsed.scheme != "https" or not hostname or not allowed:
        raise RuntimeError("Refusing an untrusted or non-HTTPS download URL")
    return url


def api_request(url: str, token: str, *, binary: bool = False) -> bytes:
    """Make an authenticated GitHub API request and return its response bytes."""
    _validate_https_url(url, allowed_host="api.github.com")
    request = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json" if not binary else "application/octet-stream",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "devsecops-ci-artifact-collector",
        },
    )
    try:
        if not binary:
            # The URL is restricted to the HTTPS GitHub API host above.
            with urllib.request.urlopen(request, timeout=60) as response:  # nosec B310
                return response.read()

        # Do not forward the GitHub bearer token to the external artifact host.
        opener = urllib.request.build_opener(_NoRedirect())
        try:
            with opener.open(request, timeout=60) as response:
                return response.read()
        except urllib.error.HTTPError as redirect:
            if redirect.code not in {301, 302, 303, 307, 308}:
                raise
            location = redirect.headers.get("Location")
            if not location:
                raise RuntimeError("GitHub returned an invalid artifact download URL")
            _validate_https_url(location)
            public_request = urllib.request.Request(
                location,
                headers={"Accept": "application/octet-stream",
                         "User-Agent": "devsecops-ci-artifact-collector"},
            )
            with urllib.request.urlopen(public_request, timeout=60) as response:  # nosec B310
                return response.read()
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"GitHub API request failed with HTTP {exc.code}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError("Unable to reach GitHub API") from exc


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, file_pointer, code, message, headers, new_url):
        return None


def select_successful_run(runs: list[dict[str, Any]], branch: str) -> dict[str, Any]:
    """Return the newest completed successful run on the requested branch."""
    for run in runs:
        if (
            run.get("head_branch") == branch
            and run.get("status") == "completed"
            and run.get("conclusion") == "success"
            and run.get("id")
            and run.get("head_sha")
        ):
            return run
    raise ValueError(f"No completed successful workflow run found for branch {branch!r}")


def extract_artifact_zip(archive: bytes, destination: Path) -> None:
    """Extract an artifact ZIP while rejecting path traversal entries."""
    destination_resolved = destination.resolve()
    with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
        for item in bundle.infolist():
            target = (destination / item.filename).resolve()
            if target != destination_resolved and destination_resolved not in target.parents:
                raise ValueError("Artifact ZIP contains an unsafe file path")
            if item.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with bundle.open(item) as source, target.open("wb") as output:
                    output.write(source.read())


def copy_reports(download_dir: Path, reports_dir: Path) -> list[str]:
    """Copy only known report filenames from extracted artifact directories."""
    reports_dir.mkdir(parents=True, exist_ok=True)
    copied: list[str] = []
    for source_name, destination_name in REPORT_FILES.items():
        matches = sorted(download_dir.rglob(source_name))
        if not matches:
            continue
        if source_name.startswith("sbom.") and len(matches) > 1:
            matches.sort(key=lambda path: ("signed-sbom-artifacts" not in path.parts, str(path)))
        (reports_dir / destination_name).write_bytes(matches[0].read_bytes())
        copied.append(destination_name)
    return copied


def download_latest(repository: str, branch: str, reports_dir: Path, token: str) -> dict[str, Any]:
    """Download allow-listed reports from one successful workflow run."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise ValueError("Repository must use owner/name format")
    if not re.fullmatch(r"[A-Za-z0-9_./-]+", branch) or ".." in branch:
        raise ValueError("Branch contains unsupported characters")
    encoded_branch = urllib.parse.quote(branch, safe="")
    encoded_repo = urllib.parse.quote(repository, safe="/")
    runs_url = (
        f"{API_ROOT}/repos/{encoded_repo}/actions/workflows/ci.yml/runs"
        f"?branch={encoded_branch}&status=success&per_page=20"
    )
    runs_data = json.loads(api_request(runs_url, token))
    run = select_successful_run(runs_data.get("workflow_runs", []), branch)

    artifacts_url = (
        f"{API_ROOT}/repos/{encoded_repo}/actions/runs/{run['id']}/artifacts?per_page=100"
    )
    artifacts = json.loads(api_request(artifacts_url, token)).get("artifacts", [])
    with tempfile.TemporaryDirectory(prefix="devsecops-artifacts-") as temp:
        download_dir = Path(temp)
        for artifact in artifacts:
            if artifact.get("expired") or artifact.get("name") not in {
                "signed-sbom-artifacts", "grype-security-report", "trivy-security-report",
                "checkov-iac-security-report", "owasp-zap-dast-reports",
                "agentic-security-triage", "opa-zero-trust-evidence", "sbom-audit-report",
            }:
                continue
            artifact_id = artifact.get("id")
            if not artifact_id:
                continue
            archive_url = (
                f"{API_ROOT}/repos/{encoded_repo}/actions/artifacts/{artifact_id}/zip"
            )
            archive = api_request(archive_url, token, binary=True)
            extract_artifact_zip(archive, download_dir / str(artifact_id))
        copied = copy_reports(download_dir, reports_dir)

    if not copied:
        raise RuntimeError(f"Workflow run {run['id']} contained no recognized security reports")

    manifest = {
        "repository": repository,
        "workflow": "ci.yml",
        "branch": branch,
        "run_id": run["id"],
        "commit_sha": run["head_sha"],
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
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token:
        parser.error("Set GH_TOKEN or GITHUB_TOKEN (for example: export GH_TOKEN=$(gh auth token))")
    manifest = download_latest(args.repository, args.branch, args.output, token)
    print(f"Downloaded {len(manifest['files'])} report files from run {manifest['run_id']}")
    print(f"Commit: {manifest['commit_sha']}")
    print(f"Output: {args.output.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
