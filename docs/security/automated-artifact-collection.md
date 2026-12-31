# Automated CI artifact collection

The dashboard reads local evidence files from `reports/`. Use the downloader
to populate that directory from one completed, successful GitHub Actions run.

## Requirements

- Install and authenticate GitHub CLI (`gh auth login`).
- Ensure your GitHub account can read Actions artifacts for this repository.
- Run from the repository root.

## Download the latest successful main-branch evidence

```bash
python scripts/download_ci_artifacts.py
```

The script selects the newest completed successful `ci.yml` run on `main`,
downloads its artifacts with GitHub CLI, and copies only recognized security
reports into `reports/`. It writes `reports/ci-artifact-manifest.json`
containing the workflow run ID, commit SHA, branch, and files collected.

You can select another branch or output directory:

```bash
python scripts/download_ci_artifacts.py --branch main --output reports
```

Then start the dashboard:

```bash
python -m streamlit run dashboard/app.py
```

## Safety and evidence handling

- The downloader requires a completed successful run on the requested branch.
- All downloaded reports come from the same workflow run, avoiding accidental
  mixing of scan evidence from different commits.
- Only known report filenames are copied; unrelated artifacts are ignored.
- Missing report files remain missing. They are not synthesized or marked as
  passing.
- The script uses the authenticated GitHub CLI; it does not store tokens or
  credentials in the repository.
- GitHub Actions artifact retention still applies. Expired artifacts cannot
  be recovered by this script.
- The dashboard remains a local viewer. This step automates collection but
  does not independently verify Cosign signatures or re-evaluate OPA policy.
