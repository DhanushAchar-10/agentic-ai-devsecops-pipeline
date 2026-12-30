import pytest

from scripts.build_provenance import create_predicate


def test_builds_provenance_for_main_workflow():
    repository = "DhanushAchar-10/agentic-ai-devsecops-pipeline"
    commit = "a" * 40
    workflow_ref = f"{repository}/.github/workflows/ci.yml@refs/heads/main"
    result = create_predicate(
        repository, commit, "refs/heads/main", workflow_ref,
        "b" * 40, "12345", "1"
    )
    assert result["buildDefinition"]["resolvedDependencies"][0]["digest"]["gitCommit"] == commit
    assert result["runDetails"]["metadata"]["invocationId"].endswith("/12345/attempts/1")


def test_rejects_non_main_ref():
    repository = "DhanushAchar-10/agentic-ai-devsecops-pipeline"
    with pytest.raises(ValueError, match="main"):
        create_predicate(
            repository, "a" * 40, "refs/heads/feature",
            f"{repository}/.github/workflows/ci.yml@refs/heads/feature",
            "b" * 40, "12345", "1"
        )


def test_rejects_unexpected_workflow_identity():
    with pytest.raises(ValueError, match="workflow identity"):
        create_predicate(
            "DhanushAchar-10/agentic-ai-devsecops-pipeline",
            "a" * 40, "refs/heads/main", "unexpected-workflow",
            "b" * 40, "12345", "1"
        )
