import json
from pathlib import Path

import pytest

from scripts.download_ci_artifacts import copy_reports, select_successful_run


def test_select_successful_run_ignores_failed_or_other_branch_runs():
    runs = [
        {"databaseId": 8, "headSha": "bad", "headBranch": "main",
         "status": "completed", "conclusion": "failure"},
        {"databaseId": 7, "headSha": "other", "headBranch": "feature/x",
         "status": "completed", "conclusion": "success"},
        {"databaseId": 6, "headSha": "good", "headBranch": "main",
         "status": "completed", "conclusion": "success"},
    ]
    assert select_successful_run(runs, "main")["databaseId"] == 6


def test_select_successful_run_fails_closed_when_no_success_exists():
    with pytest.raises(ValueError, match="No completed successful"):
        select_successful_run(
            [{"databaseId": 3, "headSha": "x", "headBranch": "main",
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
