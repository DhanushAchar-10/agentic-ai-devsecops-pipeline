from pathlib import Path

import pytest

from scripts.security_test_generator import collect_changed_files, generate_plan, suggest_tests


def test_python_file_gets_baseline_security_test_suggestions():
    suggestions = suggest_tests("app/service.py", "def handle(value):\n    return value\n")
    categories = {item["category"] for item in suggestions}
    assert {"input-validation", "error-handling"} <= categories
    assert all(item["execution_status"] == "suggested_not_executed" for item in suggestions)


def test_command_execution_and_sql_patterns_are_detected():
    source = "import subprocess\nsubprocess.run(command)\ncursor.execute(query)\n"
    categories = {item["category"] for item in suggest_tests("app/db.py", source)}
    assert "command-execution" in categories
    assert "sql-injection" in categories


def test_secret_and_network_patterns_are_detected():
    source = "api_key = get_secret()\nrequests.get(url)\n"
    categories = {item["category"] for item in suggest_tests("app/client.py", source)}
    assert "secret-handling" in categories
    assert "network-boundary" in categories


def test_workflow_and_docker_configuration_get_policy_suggestions():
    workflow = suggest_tests(".github/workflows/build.yml", "permissions: write-all\n")
    docker = suggest_tests("Dockerfile", "FROM python:3.12\nUSER app\n")
    assert "ci-policy" in {item["category"] for item in workflow}
    assert "container-hardening" in {item["category"] for item in docker}


def test_plan_only_includes_supported_files(tmp_path: Path):
    (tmp_path / "service.py").write_text("def run(): pass\n", encoding="utf-8")
    (tmp_path / "notes.md").write_text("not source", encoding="utf-8")
    plan = generate_plan(["service.py", "notes.md", "../outside.py"], tmp_path)
    assert plan["changed_files_analyzed"] == 1
    assert plan["tests_executed"] == 0
    assert plan["review_required"] is True


def test_invalid_git_shas_are_rejected():
    with pytest.raises(ValueError, match="valid Git commit SHAs"):
        collect_changed_files("not-a-sha", "also-not-a-sha")
