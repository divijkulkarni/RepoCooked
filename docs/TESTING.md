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
