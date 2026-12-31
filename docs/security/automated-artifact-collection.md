# Automated CI artifact collection

The dashboard reads local evidence files from `reports/`. Use the downloader
to populate that directory from one completed, successful GitHub Actions run.

## Requirements

- Install and authenticate GitHub CLI (`gh auth login`).
- Ensure your GitHub account can read Actions artifacts for this repository.
- Run from the repository root.

## Download the latest successful main-branch evidence

Set a temporary environment variable from the authenticated GitHub CLI session
and run the collector:

```bash
export GH_TOKEN="$(gh auth token)"
python scripts/download_ci_artifacts.py
unset GH_TOKEN
```

The script uses GitHub's HTTPS API directly; it does not launch subprocesses or
store credentials. It selects the latest completed successful `ci.yml` run on
`main`, downloads the allow-listed security artifacts, and writes
`reports/ci-artifact-manifest.json` with the run ID and commit SHA.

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
- Only named security artifacts and recognized report filenames are collected.
- ZIP extraction rejects path traversal entries.
- Missing reports remain missing. They are not synthesized or marked as passing.
- The dashboard displays the manifest's run and commit identity.
- GitHub Actions artifact retention still applies. Expired artifacts cannot be recovered.
- The dashboard does not independently verify Cosign signatures or re-evaluate OPA.
