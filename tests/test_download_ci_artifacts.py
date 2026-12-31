import json
from pathlib import Path

import pytest

from scripts.download_ci_artifacts import (
    _validate_https_url,
    copy_reports,
    extract_artifact_zip,
    select_successful_run,
)


def test_select_successful_run_ignores_failed_or_other_branch_runs():
    runs = [
        {"id": 8, "head_sha": "bad", "head_branch": "main",
         "status": "completed", "conclusion": "failure"},
        {"id": 7, "head_sha": "other", "head_branch": "feature/x",
         "status": "completed", "conclusion": "success"},
        {"id": 6, "head_sha": "good", "head_branch": "main",
         "status": "completed", "conclusion": "success"},
    ]
    assert select_successful_run(runs, "main")["id"] == 6


def test_select_successful_run_fails_closed_when_no_success_exists():
    with pytest.raises(ValueError, match="No completed successful"):
        select_successful_run(
            [{"id": 3, "head_sha": "x", "head_branch": "main",
              "status": "completed", "conclusion": "failure"}],
            "main",
        )


def test_copy_reports_only_allowlisted_files(tmp_path):
    download = tmp_path / "download"
    reports = tmp_path / "reports"
    artifact = download / "grype-security-report"
    artifact.mkdir(parents=True)
    (artifact / "grype-report.json").write_text('{"matches": []}', encoding="utf-8")
    (artifact / "unrelated.txt").write_text("ignore me", encoding="utf-8")

    copied = copy_reports(download, reports)

    assert copied == ["grype-report.json"]
    assert json.loads((reports / "grype-report.json").read_text()) == {"matches": []}
    assert not (reports / "unrelated.txt").exists()


def test_copy_reports_prefers_signed_sbom_artifact(tmp_path):
    download = tmp_path / "download"
    reports = tmp_path / "reports"
    (download / "generated-sbom").mkdir(parents=True)
    (download / "signed-sbom-artifacts").mkdir(parents=True)
    (download / "generated-sbom" / "sbom.cyclonedx.json").write_text("generated")
    (download / "signed-sbom-artifacts" / "sbom.cyclonedx.json").write_text("signed")
    (download / "signed-sbom-artifacts" / "sbom.sigstore.json").write_text("{}")

    copied = copy_reports(download, reports)

    assert "sbom.cyclonedx.json" in copied
    assert (reports / "sbom.cyclonedx.json").read_text() == "signed"
    assert (reports / "sbom.sigstore.json").exists()



def test_extract_artifact_zip_rejects_path_traversal(tmp_path):
    import io
    import zipfile

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("../outside.txt", "unsafe")

    with pytest.raises(ValueError, match="unsafe file path"):
        extract_artifact_zip(archive.getvalue(), tmp_path / "extract")


def test_extract_artifact_zip_extracts_valid_report(tmp_path):
    import io
    import zipfile

    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("reports/grype-report.json", '{"matches": []}')

    destination = tmp_path / "extract"
    extract_artifact_zip(archive.getvalue(), destination)

    assert (destination / "reports/grype-report.json").read_text() == '{"matches": []}'



def test_validate_https_url_accepts_github_api():
    assert _validate_https_url(
        "https://api.github.com/repos/example/project",
        allowed_host="api.github.com",
    )


@pytest.mark.parametrize(
    "url",
    [
        "file:///etc/passwd",
        "http://api.github.com/repos/example/project",
        "https://attacker.example/payload.zip",
    ],
)
def test_validate_https_url_rejects_untrusted_urls(url):
    with pytest.raises(RuntimeError, match="untrusted or non-HTTPS"):
        _validate_https_url(url)


def test_validate_https_url_accepts_github_artifact_storage():
    assert _validate_https_url(
        "https://release-assets.githubusercontent.com/artifact.zip"
    )
