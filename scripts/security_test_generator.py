"""Generate a change-aware security test plan from a Git diff.

The generator emits reviewable test suggestions only. It does not execute
generated code, modify application files, or treat static matches as proof
that a vulnerability exists.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess  # nosec B404 - fixed-argument Git metadata query; no shell is used.
from pathlib import Path
from typing import Any

SOURCE_SUFFIXES = {".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".java", ".rb", ".php"}
CONFIG_NAMES = {"Dockerfile", "docker-compose.yml", "docker-compose.yaml"}
TESTS: tuple[tuple[str, str, str, str], ...] = (
    ("input-validation", "Reject malformed and unexpected input",
     "Exercise missing, malformed, oversized, and unexpected values.",
     "Assert invalid input is rejected with a controlled error."),
    ("error-handling", "Fail safely without exposing internal details",
     "Exercise dependency failures and malformed data.",
     "Assert errors are handled and secrets or stack traces are not returned."),
)


def _case(category: str, title: str, rationale: str, assertion: str, path: str) -> dict[str, str]:
    return {
        "target": path,
        "category": category,
        "test_name": title,
        "rationale": rationale,
        "suggested_assertion": assertion,
        "execution_status": "suggested_not_executed",
    }


def suggest_tests(path: str, content: str) -> list[dict[str, str]]:
    """Return conservative security test suggestions based on file signals."""
    lower_path = path.lower()
    lower = content.lower()
    cases: list[dict[str, str]] = []

    if Path(path).suffix.lower() in SOURCE_SUFFIXES:
        for category, title, rationale, assertion in TESTS:
            cases.append(_case(category, title, rationale, assertion, path))

    rules = [
        (r"\b(eval|exec)\s*\(|os\.system\s*\(|subprocess\.", "command-execution",
         "Review dynamic or operating-system command execution.",
         "Assert untrusted input cannot alter the command or code being executed."),
        (r"\.execute\s*\(|cursor\s*\(|select\s+.+\s+from\s+", "sql-injection",
         "Review database query construction and parameter binding.",
         "Assert user-controlled values are passed as query parameters, not concatenated SQL."),
        (r"\b(open\s*\(|pathlib|send_file|read_text|write_text)\b", "path-handling",
         "Review file access and path normalization.",
         "Assert paths outside the approved data directory are rejected."),
        (r"requests\.|urllib\.|httpx\.|fetch\s*\(", "network-boundary",
         "Review outbound request validation, redirects, and timeouts.",
         "Assert untrusted destinations are restricted and requests have bounded timeouts."),
        (r"password|secret|api[_-]?key|access[_-]?token|authorization", "secret-handling",
         "Review credential storage, logging, and access control.",
         "Assert credentials are not logged or exposed and access is appropriately restricted."),
        (r"yaml\.load\s*\(", "unsafe-deserialization",
         "Review YAML deserialization behavior.",
         "Assert untrusted YAML is loaded with a safe loader."),
    ]
    for pattern, category, rationale, assertion in rules:
        if re.search(pattern, lower):
            cases.append(_case(category, f"Test {category.replace('-', ' ')} controls",
                               rationale, assertion, path))

    if "dockerfile" in lower_path or Path(path).name in CONFIG_NAMES:
        cases.append(_case(
            "container-hardening", "Verify container runtime hardening",
            "Review user identity, writable paths, capabilities, and runtime options.",
            "Assert the container runs non-root and passes read-only/no-new-privileges checks.",
            path,
        ))

    if lower_path.startswith((".github/workflows/", "policies/")) or lower_path.endswith((".yml", ".yaml")):
        cases.append(_case(
            "ci-policy", "Verify CI permissions and policy fail-closed behavior",
            "Review workflow permissions, third-party actions, and policy defaults.",
            "Assert permissions are least-privilege and missing/invalid evidence is denied.",
            path,
        ))

    if lower_path.endswith((".tf", ".tfvars")) or "/terraform/" in lower_path:
        cases.append(_case(
            "iac-security", "Test infrastructure security configuration",
            "Review exposed services, storage access, encryption, and identity permissions.",
            "Assert public access and wildcard permissions are absent unless explicitly justified.",
            path,
        ))

    # Deduplicate by category while preserving deterministic order.
    unique: dict[str, dict[str, str]] = {}
    for item in cases:
        unique.setdefault(item["category"], item)
    return list(unique.values())


def collect_changed_files(base: str, head: str) -> list[str]:
    if not re.fullmatch(r"[0-9a-fA-F]{7,40}", base) or not re.fullmatch(r"[0-9a-fA-F]{7,40}", head):
        raise ValueError("base and head must be valid Git commit SHAs")
    git_executable = shutil.which("git")
    if git_executable is None:
        raise RuntimeError("Git executable is not available")
    # Both revisions are validated hexadecimal SHAs; the argument list is fixed
    # and shell=False (the default), so input cannot become shell syntax.
    result = subprocess.run(  # nosec B603 - validated SHAs, absolute executable, fixed argv, no shell.
        [git_executable, "diff", "--name-only", base, head, "--"],
        check=True, capture_output=True, text=True,
    )
    return sorted({line.strip() for line in result.stdout.splitlines() if line.strip()})


def generate_plan(changed_files: list[str], root: Path) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    for relative in sorted(set(changed_files)):
        candidate = (root / relative).resolve()
        if root.resolve() not in candidate.parents or not candidate.is_file():
            continue
        if candidate.suffix.lower() not in SOURCE_SUFFIXES and candidate.name not in CONFIG_NAMES and candidate.suffix.lower() not in {".yml", ".yaml", ".tf", ".tfvars"}:
            continue
        try:
            content = candidate.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        suggestions = suggest_tests(relative, content)
        if suggestions:
            entries.append({"file": relative, "suggestions": suggestions})

    total = sum(len(entry["suggestions"]) for entry in entries)
    return {
        "generator": "change-aware-security-test-generator",
        "mode": "deterministic_rules",
        "changed_files_analyzed": len(entries),
        "suggested_test_cases": total,
        "tests_executed": 0,
        "review_required": True,
        "files": entries,
        "notice": "Suggestions are advisory. Review and implement tests before relying on them; no generated code was executed.",
    }


def render_markdown(plan: dict[str, Any]) -> str:
    lines = [
        "# Change-aware Security Test Generation",
        "",
        f"- Files analyzed: {plan['changed_files_analyzed']}",
        f"- Suggested test cases: {plan['suggested_test_cases']}",
        f"- Tests executed by generator: {plan['tests_executed']}",
        f"- Mode: {plan['mode']}",
        "",
        f"> {plan['notice']}",
        "",
    ]
    if not plan["files"]:
        lines.append("No supported security-sensitive source or configuration changes were detected.")
    for entry in plan["files"]:
        lines.extend([f"## {entry['file']}", ""])
        for item in entry["suggestions"]:
            lines.extend([
                f"### {item['test_name']}",
                f"- Category: {item['category']}",
                f"- Why: {item['rationale']}",
                f"- Suggested assertion: {item['suggested_assertion']}",
                "- Status: Suggested; not executed",
                "",
            ])
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    parser.add_argument("--json-output", type=Path, required=True)
    parser.add_argument("--markdown-output", type=Path, required=True)
    args = parser.parse_args()
    try:
        root = Path.cwd()
        changed = collect_changed_files(args.base, args.head)
        plan = generate_plan(changed, root)
        for path, content in (
            (args.json_output, json.dumps(plan, indent=2) + "\n"),
            (args.markdown_output, render_markdown(plan) + "\n"),
        ):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
    except (OSError, subprocess.CalledProcessError, ValueError) as exc:
        parser.error(str(exc))
    print(f"Analyzed {plan['changed_files_analyzed']} changed files; suggested {plan['suggested_test_cases']} security test cases.")


if __name__ == "__main__":
    main()
