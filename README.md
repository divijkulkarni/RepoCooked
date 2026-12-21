# RepoCooked
## How cooked is your repository?

This is a frontend rebuild of the v0.3 diagnostics edition. It preserves analyzer logic, the Groq integration, existing rule identifiers, review format and database filename. Scores are heuristic. The heat-themed branding does not change severity levels.

### Run on Windows

Extract the complete ZIP into a fresh folder. Keep the original installation for its local history. In PowerShell open the folder containing this README.

```powershell
python Start-Groq.py --port 8030
```

Visit http://127.0.0.1:8030/home. For local guidance without a provider, run `python launch.py --port 8030` instead. The app requires Python 3.11+, Node 22 with npm and first-run access to package registries. Set up Gitleaks on PATH. Groq uses GROQ_API_KEY or prompts for the key without echoing it.

The dashboard, scanner, findings, source intelligence, reports and settings use live API data. RepoCooked-Review.html opens offline and reads previous JSON exports. RepoCooked-Preview.html is an optional local design tour with illustrative data only.

Use `python launch.py --test` for regression tests and `python launch.py --benchmark` for a local benchmark. Full production hosting, authentication and worker isolation are outside this release.

## What changed

- Evidence and general impact guidance are rendered locally. Groq, Gemini and OpenAI receive only analyzer, rule, severity, confidence and CWE metadata. They select two different review checks. Unknown IDs, extra fields, free text and provider errors trigger local fallback. This limits attribution errors. Scanner messages, inferred context and review priorities can still be wrong. A finding does not prove runtime impact.
- Repo Intelligence shows application, third-party, generated and minified groups. Inspect each file's reason. Directory and known-library markers take precedence over generated and compact-code heuristics. Unrecognized files default to application. Non-code assets count under files but do not add to parsed metrics. The application group receives the parser budget first. Up to 250 files total contribute to parsed complexity and lines. Outliers use only parsed application files. Coverage still depends on ingestion limits and individual tool exclusions, including node_modules and build output. The scanner retains whole-snapshot languages for analyzer selection.
- Run `python launch.py --benchmark` in another terminal from the project root. Refresh Settings → Local benchmark. Results and case labels are saved to backend/benchmark-results.json. The included reference run is separate in docs/benchmark-reference.json.

## Benchmark interpretation

The suite in backend/app/benchmark.py writes synthetic Python text to temporary files, then invokes production adapters. No fixture runs. Each file has one target policy rule. Other rule matches are ignored. Bandit and Ruff have 16 cases across evaluation, TLS verification, assertions used for validation and shell calls. Semgrep has 12 applicable cases because the bundled rules omit assertions. Secret and dependency analyzers are outside this suite. Unavailable tools and incomplete runs receive no scores.

Precision = TP/(TP+FP), recall = TP/(TP+FN), false-positive rate = FP/(FP+TN), F1 = 2TP/(2TP+FP+FN). Undefined fractions display a dash. Results describe a small regression set only. They cannot estimate accuracy on arbitrary repositories or validate LLM performance.

Review RepoCooked reports, check what actually ran and keep a record of follow-up decisions. This rebuild retains the existing FastAPI backend, React UI, analysis adapters and GitHub Action. It is intended for one developer on a trusted computer.

## Start on Windows

Extract the whole ZIP into a fresh folder. Keep your previous installation until you have verified the new one.

**Open a report immediately** by double-clicking `RepoCooked-Review.html`. It works without a server, package installation or API key. Use **Open report** with a completed CodeGuard JSON export from your previous installation. **Try illustrative data** opens a fictional example.

**Start the full application** by double-clicking `Start-RepoCooked.cmd` or running the following command in PowerShell from the extracted project root.

```powershell
python launch.py
```

Use Python 3.11 or newer and Node.js 22 with npm. Python 3.12 is the reference interpreter for the backend tests. The first run requires package registry access. It creates a root .venv, installs backend requirements, attempts the optional Windows Python tools and builds the frontend using npm ci. No PowerShell activation or execution policy change is required.

After startup open [the local dashboard](http://127.0.0.1:8000/dashboard). Stop the server with Ctrl+C. If your previous server is still on port 8000, run `python launch.py --port 8010` and open [the alternate dashboard](http://127.0.0.1:8010/dashboard).

| Command | Result |
|---|---|
| `python launch.py --doctor` | Show interpreter, command lookup and UI build status without installing packages |
| `python launch.py --test` | Prepare the app, then run frontend and backend tests |
| `python launch.py --rebuild` | Refresh the managed environment and frontend build |
| `python launch.py --review` | Open the source version of the standalone review page |
| `python build_reader.py` | Regenerate the single-file reader after editing its source |

## Review workflow

1. Open **Reports** and select **Review & compare** on a completed run. Alternatively open an exported JSON file with the offline reader.
2. Check **Analyzer activity** before interpreting totals. A version check only confirms the command responded. A completed scan can include skipped tools or timeouts. A new run with zero completed tools is recorded as failed.
3. Choose **Compare previous run** when connected to the local API, or **Load baseline file** with another report for the same repository and branch. The API picks the nearest earlier completed run by creation time.
4. Filter by severity, decision or change. Add an assignee and notes. These fields are local annotations and never send a notification.
5. **Save review** downloads a JSON copy of the current report with your decisions. Reopen that file later to resume. The baseline must be loaded again. The server does not store annotations.
6. **Export list** downloads a filtered CSV including private notes. **Print summary** uses the full report and excludes paths, excerpts, assignees and notes. The print dialog can save a PDF.

The comparison uses analyzer, rule, path, line, title and occurrence. A moved line may appear as an addition and an absence. An absent result is not evidence of a verified fix. The offline reader accepts up to 20,000 findings and a 128 MiB file. Use smaller reports for responsive review.

## Existing user data

The desktop launcher uses backend/codeguard.db by default. It starts with a fresh database in a new extraction. To preserve an old SQLite history, stop the old server and back up its database including any matching WAL and SHM files. Copy the database set into the new backend directory before first startup. Never overwrite an existing database without a backup. The review reader works independently with JSON exports. Do not copy node_modules or an old virtual environment.

## Local configuration

Settings are optional. Copy .env.example to .env at the root for overrides. AI defaults to deterministic explanations and automatic generation starts off. An external AI request requires a configured provider and credentials. Keep credentials out of the frontend and source control. Dependency tools may make network requests independently.

The Windows launcher attempts to install Semgrep with the other Python tools. It uses Gitleaks from PATH. If Gitleaks is missing, run `winget install --id Gitleaks.Gitleaks -e` and reopen PowerShell. Linux and macOS launchers install only the core backend requirements. Check **Settings** for actual tool status. Native grammar availability depends on Python wheels. If a wheel is missing, use a clean extraction with Python 3.12. No feature requires running the included sample applications.

Use only your own code or projects you are authorized to review. Keep the API on loopback. This release lacks account isolation, durable background workers and a hardened execution sandbox. See [testing](docs/TESTING.md), [architecture](docs/architecture.md), [API](docs/API.md), [privacy](docs/security-and-privacy.md) and [local development](docs/deployment.md).

## Production candidate
See [staging and mandatory release gates](docs/PRODUCTION-CANDIDATE.md). Do not expose the development stack or open public access before verification.
