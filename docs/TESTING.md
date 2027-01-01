# Testing v0.6.1

For local smoke checks use the [desktop quick start](../README.md#quick-start). Test a controlled Python ZIP and a repository you own. Verify the health endpoint, history after restart, foreign-origin rejection and coverage for each selected tool. The labeled Python benchmark exercises the available default tools and requires completed coverage. `backend/parity_check.py` separately exercises five offline analyzers and needs the optional tools. `--online` adds registry lookups. Never run sample applications.

The [GitHub checks](../.github/workflows/checks.yml) exercise Windows installation and the Linux Compose desktop. Review the local release gate and the separate advanced image audit. An unsuccessful audit needs investigation even when a functional test passes. Compare the affected dependencies to those installed by the chosen profile.

## Historical data

The following verification record is for the original v0.3 build. Run `python launch.py --test` to verify this patched build locally.

# Verification and limitations

## Rebuild checks

| Check | Result in the build workspace |
|---|---|
| Backend pytest | 87 passed. Starlette emitted a test-client deprecation warning. |
| React and review tests | 19 passed. Two render populated benchmark and classification tables. Eight check initial server-rendered routes. Nine check the reader with lightweight DOM substitutes. |
| TypeScript project check | Passed with tsc -b |
| Python compilation and reader JavaScript syntax | Passed |
| Standalone reader | CSP hashes verified. The portable version contains no fetch calls. |
| Vite production build | Blocked. The uploaded native Rollup packages were for Windows. The Linux binary could not be downloaded. |
| Chromium | Unverified. The local executable was absent and the separate browser could not access the test server. |
| Windows launcher, Docker, CI, live GitHub and AI providers | Unverified here |

The test host used Python 3.12, Node 24, preinstalled libraries and selected dependencies from the original upload. It could not perform a fresh online install. Dependency folders are intentionally excluded from distribution.

The included reference benchmark used Bandit 1.9.4. Ruff and Semgrep were unavailable on this host. Groq responses were simulated. The new integration tests use an explicitly synthetic analyzer result to exercise persistence, local explanations, filters and export. Branch tests use simulated GitHub responses. No live detection rate, precision, recall or model accuracy is claimed.

## Local checks

Run from the extracted project root after installing Python and Node.

```powershell
python launch.py --doctor
python launch.py --test
```

The test command prepares the environment and production UI before running tests. For individual checks after setup, use the commands below.

```powershell
Set-Location frontend
npm run typecheck
npm test
npm run build
Set-Location ..\backend
..\.venv\Scripts\python.exe -m pytest -q -rs
```

The tests set a separate temporary SQLite database and disable external AI credentials. The legacy analyzer benchmark may invoke installed tools when Bandit is present. Review network settings before running optional external utilities.

For the optional offline-reader browser test, use the following from the project root. It uses Chromium at two viewport sizes and tests form editing, CSV, JSON download and restore.

```powershell
.\.venv\Scripts\python.exe -m pip install playwright
.\.venv\Scripts\python.exe -m playwright install chromium
.\.venv\Scripts\python.exe frontend\tests\browser_check.py
```

## Manual acceptance

1. Confirm an empty installation shows no synthetic dashboard metrics.
2. Select the illustrative workspace explicitly or open a previously exported report. Edit a decision and save the review.
3. Reopen the saved JSON. Check the owner, decision and note.
4. Load a baseline for the same project and branch. Confirm cross-branch comparisons are rejected.
5. Check the print preview excludes private notes and source excerpts. Check CSV contains only filtered rows.
6. For an existing local scan, inspect tool statuses, branch, file count and timestamps. Failed or partial runs require review.

## Quantum preview

After the normal local setup, run these commands from the repository root with the backend environment active. The schema check uses the same `cyclonedx-python-lib[json-validation]` extra as CI.

```sh
python -m pytest backend/tests/test_quantum.py -q
python backend/validate_cbom.py
python backend/validate_cbom.py path/to/export.cbom.json
python backend/quantum_bench.py 1000
python backend/quantum_bench.py 6000
```

Run the complete suite from `backend` with `python -m pytest -q`, then `python restart_check.py` and `python parity_check.py`. Keep application source fixed during cache tests. In `frontend` run `npm test`, `npm run lint` and `npm run build`. Use the built UI to launch a standalone inventory and check that no conventional risk appears. Exercise search, filters, page changes and empty results, then validate the downloaded CBOM.

Positive fixtures check for an expected non-import observation. Negative fixtures require a completely empty inventory. These checks do not estimate repository-level precision or recall.


## v0.6.0 Windows hardening run

Python 3.12.10 and Node 26.7.0 on Windows 11 passed 235 backend and 33 frontend tests. The workflow targets Node 22, which was not revalidated on this machine. The regression set covers profile separation, owner checks, cache invalidation, partial inventory handling, filenames outside Latin-1, changing source sizes, digest mismatches and queued inventory recovery. Do not modify analyzer sources while comparing warm runs.

The local browser run covered the React routes and standalone review workflow, four viewport widths and actual downloads. The standalone check requires Python Playwright and its Chromium browser. Run `python frontend/tests/browser_check.py` from the root with the browser installed. Full visual and assistive technology coverage is still pending.

Use `python backend/parity_check.py --online` only when advisory queries for the synthetic public package coordinates are permitted. The offline default checks five analyzers. The most recent seven-tool check matched full scans both before and after an edit.
