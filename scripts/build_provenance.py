"""Create a minimal SLSA v1 provenance predicate from GitHub Actions context."""
from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

SHA_RE = re.compile(r"^[a-f0-9]{40}$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


def create_predicate(
    repository: str,
    commit: str,
    ref: str,
    workflow_ref: str,
    workflow_sha: str,
    run_id: str,
    run_attempt: str,
) -> dict:
    if not REPO_RE.fullmatch(repository):
        raise ValueError("Repository must be in owner/name format")
    if not SHA_RE.fullmatch(commit) or not SHA_RE.fullmatch(workflow_sha):
        raise ValueError("Commit and workflow SHA values must be 40-character hex strings")
    if ref != "refs/heads/main":
        raise ValueError("Provenance may only be created for the main branch")
    expected_workflow = f"{repository}/.github/workflows/ci.yml@{ref}"
    if workflow_ref != expected_workflow:
        raise ValueError("Unexpected workflow identity")
    if not run_id.isdigit() or not run_attempt.isdigit():
        raise ValueError("Workflow run identifiers must be numeric")

    return {
        "buildDefinition": {
            "buildType": f"https://github.com/{repository}/.github/workflows/ci.yml",
            "externalParameters": {
                "workflow": {
                    "repository": f"https://github.com/{repository}",
                    "path": ".github/workflows/ci.yml",
                    "ref": ref,
                },
                "workflowRef": workflow_ref,
            },
            "internalParameters": {"workflowSha": workflow_sha},
            "resolvedDependencies": [
                {
                    "uri": f"git+https://github.com/{repository}@{commit}",
                    "digest": {"gitCommit": commit},
                }
            ],
        },
        "runDetails": {
            "builder": {"id": "https://github.com/actions/runner"},
            "metadata": {
                "invocationId": (
                    f"https://github.com/{repository}/actions/runs/"
                    f"{run_id}/attempts/{run_attempt}"
                )
            },
        },
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--ref", required=True)
    parser.add_argument("--workflow-ref", required=True)
    parser.add_argument("--workflow-sha", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--run-attempt", required=True)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()

    try:
        predicate = create_predicate(
            args.repository,
            args.commit,
            args.ref,
            args.workflow_ref,
            args.workflow_sha,
            args.run_id,
            args.run_attempt,
        )
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(predicate, indent=2) + "\\n", encoding="utf-8")
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
