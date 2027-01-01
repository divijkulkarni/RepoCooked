<div align="center">

# 🔥 RepoCooked

**Know how cooked your codebase is.**

[![Recent commit](https://img.shields.io/github/last-commit/divijkulkarni/RepoCooked)](https://github.com/divijkulkarni/RepoCooked/commits/main/)
[![Issues](https://img.shields.io/github/issues/divijkulkarni/RepoCooked)](https://github.com/divijkulkarni/RepoCooked/issues)
[![Repository size](https://img.shields.io/github/repo-size/divijkulkarni/RepoCooked)](https://github.com/divijkulkarni/RepoCooked)

[Get started](#quick-start) · [CLI](#cli) · [Analyzers](#analyzers) · [Security](#security) · [Benchmarks](docs/BENCHMARKS.md)

</div>

RepoCooked combines static analysis, dependency advisories and secret detection in a local workspace. Start with the risk overview, follow a finding to its evidence, then compare a second scan after fixing the code. Local explanations require no AI account. GitHub downloads and registry advisory checks use the network.

## [v0.6.1 source-only evaluation prerelease](https://github.com/divijkulkarni/RepoCooked/releases/tag/v0.6.1)

> [!WARNING]
> **Not production-ready.** Windows native, Linux desktop Docker and advanced self-hosting remain **on HOLD** for distribution. Windows and Docker share outstanding npm dependency findings. Docker also has unresolved operating system findings. A successful install does not clear these checks. Use trusted examples on an isolated machine.

[Download verified source ZIP](https://github.com/divijkulkarni/RepoCooked/releases/download/v0.6.1/RepoCooked-0.6.1-source-d8a16c7.zip) · [SHA-256 checksum](https://github.com/divijkulkarni/RepoCooked/releases/download/v0.6.1/SHA256SUMS) · [Release notes and security findings](https://github.com/divijkulkarni/RepoCooked/releases/download/v0.6.1/RELEASE-NOTES.md)

Free, downloadable source for single-user local evaluation. There is no hosted RepoCooked service. No account, OAuth setup, AI key or subscription is required. The default explanations are deterministic. [Security limits](docs/LIMITATIONS.md) · [Privacy](docs/security-and-privacy.md) · [Report security issues](SECURITY.md)

![Security overview from a Bandit and Ruff scan of the bundled Python example](docs/images/dashboard.png)

This run found 24 distinct issues in an intentionally vulnerable training fixture. The risk score describes the whole repository. A critical aggregate can coexist with zero individually critical findings.

## Quantum Readiness

In the local workspace, use **Scanner** to choose Standard Security, Post-Quantum Readiness or Comprehensive. Quantum-only scans use the shared repository and job infrastructure and skip conventional security analyzers. Comprehensive runs keep the two scores separate.

[Explore the six views and scoring guide](docs/QUANTUM.md) · [API](docs/API.md#quantum-readiness) · [Architecture](docs/architecture.md#quantum-readiness)

![Quantum Readiness overview for the bundled Python example](docs/images/quantum.png)

The screenshot shows the bundled Python example. [Policy 2026.2](docs/QUANTUM.md) withholds scores for unknown-only evidence and incomplete eligible analysis. A name in source code does not establish runtime behavior, compliance or quantum safety. Broader provider resolution and real-world accuracy evaluation remain planned.

After installation, generate a [CycloneDX 1.6](https://cyclonedx.org/docs/1.6/json/) cryptographic bill of materials from the bundled sample.

```sh
python -I backend/repocooked.py scan sample-repositories/vuln-python-app --profile quantum --format cbom
```

## Quick start

For v0.6.1, download the verified source ZIP above and compare its SHA-256 hash with the published checksum before extracting it. **Extract it completely** into a short writable path such as `D:\RepoCooked`. The [main branch ZIP](https://github.com/divijkulkarni/RepoCooked/archive/refs/heads/main.zip) and a default Git clone track development and may differ from the prerelease.

Use a 64-bit machine. Plan for 8 GB RAM, several GB of free space and internet access for the first installation. Large scans and other applications compete for memory. Start with one small scan. Never double-click or run code from a repository you are scanning.

### Windows

1. Install [Python 3.12 x64](https://www.python.org/downloads/windows/) with the Windows `py` launcher and [Node.js 22.22.2+, 24.15.0+, or 26.0.0+](https://nodejs.org/en/download). Open a new terminal after installation.
2. Double-click **Start-RepoCooked.cmd** from the extracted folder. It creates a project virtual environment, installs dependencies and builds the interface. Keep the window open.
3. Open [RepoCooked](http://127.0.0.1:8765/home) after the server starts. Stop it with Ctrl+C. Run the same file to start again.

For setup diagnostics, use PowerShell in that folder.

~~~powershell
.\Start-RepoCooked.cmd --doctor
.\Start-RepoCooked.cmd --install-only
.\Start-RepoCooked.cmd --port 8766
~~~

The last command uses port 8766 if 8765 is busy. Use `--rebuild` to refresh dependencies. Default Windows installation requests Bandit, Ruff and pip-audit. The Windows launcher downloads integrity-checked npm 12.2.3 (with promzard 4.0.0) and tar 7.5.24 into the project virtual environment. It uses this copy for the build and scanner without changing global npm. Remaining `tar` 7.x advisories stay visible until upstream npm supports `tar` 8.x. Direct CLI use outside the launcher may resolve the host npm. Gitleaks is detected on PATH. Semgrep is optional via `--with-semgrep` because its additional dependencies have unresolved advisories. Already-installed tools remain discoverable.

Windows `SANDBOX_MODE=auto` uses a per-invocation AppContainer for eligible binaries such as Ruff, Gitleaks and the project npm CLI. Each gets Job Object limits, a temporary home and read access to the required tool and input paths. Offline tools receive no network capability. Advisory tools receive `internetClient`, which does not restrict destinations to a registry allowlist. If AppContainer setup fails for an eligible tool, that invocation fails closed. Ineligible runtimes, including some user-installed Python tools, can run as `unsandboxed-job` under the user's permissions. Set `SANDBOX_MODE=appcontainer` to require isolation and check for incomplete results. History stays in `backend/codeguard.db` by default.

To remove a dedicated Windows evaluation copy, stop the launcher, back up any history (including SQLite sidecar files), local settings and reports you need, then remove only that extracted copy. Keep working Git checkouts and shared Python and Node installations. User-level package caches may remain.

### Linux with Docker

Use Docker Engine with BuildKit and Compose v2 on Linux x86-64. No host Python, Node, GitHub login, Redis or external database is needed. From the checkout root run

~~~bash
docker compose -f compose.local.yml build desktop egress
docker compose -f compose.local.yml up -d --wait
docker compose -f compose.local.yml ps
~~~

Open [RepoCooked](http://127.0.0.1:8765/home). To stop, run `docker compose -f compose.local.yml stop`. Use `docker compose -f compose.local.yml up -d --wait` to resume. Scan history is in the project’s `history` volume. Keep this volume and back it up before upgrading. The service binds the published port to IPv4 loopback. Never expose it through a remote proxy or attach untrusted containers to its network.

The Linux desktop stack separates execution into four minimal containers: `desktop` (loopback HTTP + SQLite `/state`), `runner` (non-root `65534:1000`, `network_mode: none`, seccomp profile, read-only `/snapshots`, no `/state` DB mount), `advisory-runner` (`pip-audit`/`npm-audit` only, internal network reaching only the `egress` allowlist proxy), and `egress` (minimal Alpine HTTPS CONNECT relay limited to `pypi.org`, `files.pythonhosted.org`, and `registry.npmjs.org`).

To remove the Linux evaluation containers and network, run `docker compose -f compose.local.yml down` from the project root. This keeps the history volume and local images. Back up history before retiring the project.

### First scan

Open [Scanner](http://127.0.0.1:8765/scanner). Choose the built-in `vuln-python-app` fixture, a public GitHub repository you may review, or a ZIP up to 50 MiB. Select Bandit and Ruff for the Python example and run Standard Security. Check each analyzer status and its reported `isolation` boundary. GitHub URLs and network advisory tools need internet access. A ZIP with local tools can be scanned without provider credentials.

For unfamiliar or hostile repositories, set `SANDBOX_MODE=appcontainer` or `SANDBOX_MODE=docker` (or use a disposable VM with no secrets or personal mounts). The [advanced authenticated profile](docs/PRODUCTION-CANDIDATE.md) is optional, supports Standard only and has separate verification requirements.

[Analyzer coverage](docs/ANALYZERS.md) · [Settings](docs/ENVIRONMENT.md) · [Architecture](docs/architecture.md) · [Recovery](docs/RECOVERY.md)

<details>
<summary>See the running scanner and results</summary>

![Scanner controls](docs/images/scanner.png)
Select a finding to inspect evidence, remediation, risk and related findings. Use the arrow keys to move between rows. On mobile, tap a row to open its details.

![Findings and tool coverage](docs/images/results.png)

</details>

## CLI

Invoke the CLI from a trusted checkout. It uses a disposable database and reads repository policy only when explicitly requested.

~~~bash
python -I backend/repocooked.py scan .
python -I backend/repocooked.py scan . --config repocooked.toml --fail-on high
python -I backend/repocooked.py scan . --format sarif > ../review.sarif
python -I backend/repocooked.py scan . --format sbom > ../inventory.cdx.json
python -I backend/repocooked.py scan . --tool ruff --exclude "fixtures/*" --format json > ../before.json
# Make a change and repeat with the same scope.
python -I backend/repocooked.py scan . --tool ruff --exclude "fixtures/*" --format json > ../after.json
python -I backend/repocooked.py compare ../before.json ../after.json
~~~

Keep output outside the target. Use UTF-8 redirection, for example PowerShell 7. Ruff, Bandit and build policy run by default. Repeat `--tool` to replace that selection. The [example policy](repocooked.toml) uses relative paths with forward slashes and case-sensitive wildcards. Choose `low`, `medium`, `high`, `critical` or `none` for `fail_on`.

| Exit | Meaning |
|---|---|
| 0 | Completed within the configured gate |
| 1 | Threshold reached |
| 2 | Invalid input, failure or incomplete checks |

Compare CLI JSON from the same repository. The command counts introduced, recurring and resolved occurrences using tool, rule, path, CWE and title. Line moves preserve the grouping. Renames, changed rules or changed coverage can look like resolutions. Dashboard reports have their own JSON format.

## Analyzers

| Tool | Review focus |
|---|---|
| Ruff and Bandit | Python quality and security patterns |
| Semgrep | Bundled rules for selected languages including Python, JavaScript, TypeScript, Java, Go, PHP, C and C++ |
| Gitleaks | Potential credentials in imported files |
| Build policy | Mutable Docker base images and GitHub Action references |
| pip-audit | Pinned Python requirements via advisory lookup |
| npm audit | Lockfile checks against the npm registry |

Install more Python tools with `python -m pip install -r backend/requirements-analyzers.txt`. Install Gitleaks separately on PATH. Settings lists host tools. Missing tools leave coverage gaps.

Inspect direct and indirect packages in npm `package-lock.json` and `npm-shrinkwrap.json` package maps, Rust `Cargo.lock`, Python `uv.lock` and `poetry.lock`, and PHP `composer.lock`. Optional OSV checks add advisory links, CVE aliases, CVSS vectors and matching fix boundaries when available. Verify compatibility and runtime reachability. Unsupported locks and ambiguous relationships can leave gaps.

## How it works

~~~mermaid
flowchart LR
  UI[React] --> API[FastAPI]
  API --> Queue[SQL job leases]
  Queue --> Worker[Local worker]
  CLI[CLI] --> Worker
  Worker --> Import[Bounded snapshot]
  Import --> Tools[Analyzer adapters]
  Import --> Graph[AST and dependencies]
  Tools --> Results[Normalize and merge]
  Graph --> Results
  Results --> DB[(SQLite or PostgreSQL)]
  DB --> API
  DB --> Reports[Reports and exports]
~~~

~~~mermaid
flowchart TD
  A[Hash imported files] --> B{Compatible snapshot?}
  B -->|No| C[Full checks]
  B -->|Yes| D[Reuse eligible rows and check changes]
  D --> E{Verify mode?}
  E -->|Yes| F[Compare and use full output]
  E -->|No| G[Rebuild context and score]
  C --> G
  F --> G
  G --> H[Commit with current lease]
~~~

In the browser, choose **Full** to rebuild a baseline, **Auto** for repeats or **Verify** to check reuse against complete output. Deletions remove cached findings. Advisory lookups rerun. Review branch history, filter findings or dismiss one with a reason. Dismissal is scan-specific and preserves evidence and severity totals.

## Security

Only process trusted inputs in native mode. AppContainers can read resources granted to all application packages, and tools outside them retain user-level access. The Linux desktop separates analyzer processes from history and uses a read-only snapshot volume shared by the runners. This does not provide per-job confidentiality. Repository ingestion and metadata parsing still run in the application. Use a disposable restricted VM for unfamiliar repositories.

Explanations default to local templates. Optional AI requests use classification metadata and omit code, paths and evidence. Detected secrets bypass external AI. Advisory services may receive private package names and versions. Reports and excerpts can be sensitive. See the [threat model](docs/THREAT-MODEL.md) and [disclosure policy](SECURITY.md).

## Configuration and integrations

| Setting | Default |
|---|---|
| `MAX_FILES` / `MAX_PARSED_FILES` | 2,500 imported / 250 parsed |
| `MAX_ARCHIVE_BYTES` / `MAX_EXTRACTED_BYTES` | 50 / 100 MiB |
| `LOCAL_CONCURRENCY` / `ANALYZER_CONCURRENCY` | Two scans and two adapters per scan |
| `ANALYZER_TIMEOUT_SECONDS` / `SCAN_TOTAL_TIMEOUT_SECONDS` | 120 / 300 seconds |
| `LOCAL_RETRIES` / `LOCAL_WRITES_PER_MINUTE` | Two retries, 120 writes per local process |
| `TOOL_MEMORY_MB` / `TOOL_CPU_SECONDS` / `TOOL_SCRATCH_MB` | 1,024 / 90 / 64 per tool |
| `LOCK_ADVISORIES` | Off |
| `AI_PROVIDER` | deterministic |
| `SANDBOX_IMAGE` | Empty for native mode |

See [.env.example](.env.example). Keep secrets out of Git. Add a read-only GitHub Actions check after installing the tools.

~~~yaml
- name: Review application sources
  run: python -I backend/repocooked.py scan . --config repocooked.toml --fail-on high
~~~

The [workflow](.github/workflows/checks.yml) includes tests, lint, build, secrets, dependencies, parity, exports and Docker checks. For a privileged review use policy and scanner code from a trusted revision. Keep write credentials away from PR code.

Download SARIF 2.1.0 at `GET /api/reports/{scan_id}?format=sarif` and CycloneDX 1.5 with `format=sbom`. Inventory covers imported declarations and supported locks only. See [API](docs/API.md), [architecture](docs/architecture.md) and [reproducible measurements](docs/BENCHMARKS.md).

## Project status

[Windows installation and native CI passed on the hardening revision](https://github.com/divijkulkarni/RepoCooked/actions/runs/53148036724). The desktop and advanced image audits failed. Check [current CI](https://github.com/divijkulkarni/RepoCooked/actions) before evaluating a newer revision. The Windows gate requires the shared checks and Windows audits independently of Docker. The combined release gate still requires the desktop checks. Advanced images have a separate audit. Optional Windows Semgrep dependencies have unresolved advisories. Live OAuth remains unverified. Skipped files, parser failures and policy exclusions limit coverage.

[Contribute](CONTRIBUTING.md) · [Conduct](CODE_OF_CONDUCT.md) · [Roadmap](ROADMAP.md) · [Changes](CHANGELOG.md) · [Report a security issue](SECURITY.md)

## License

RepoCooked application source is licensed under the [GNU Affero General Public License, version 3 only](LICENSE) (`AGPL-3.0-only`). This grant covers the original application, including the local rules. Third-party software, fonts, icons and other materials retain their own terms. See [third-party notices](THIRD_PARTY_NOTICES.md). Redis is obtained separately and excluded from this grant. The tested Redis 7.4 server is under [RSALv2 or SSPLv1](https://redis.io/legal/licenses/).

### Self-hosting and commercial use

You may self-host, modify and use the application commercially. You may charge for hosting, support or copies. If you distribute covered copies, retain notices, include the license, mark modifications and dates, and meet the applicable Corresponding Source requirements for object code. The license includes warranty and liability limitations.

Under section 13, if you modify the program and users interact with it remotely over a network, prominently offer all those users free network access to the Corresponding Source of the version they use. Include your modifications and required build and installation scripts. Keep operational credentials, actual user data and scan records out of source packages. Use safe example configuration.

### Source Code link

An unpublished build labels its link **Source Code (upstream)**. That fallback does not meet a modified host's source-offer obligation. For a release from the official repository, make the exact source publicly downloadable, set `REPOCOOKED_SOURCE_REVISION` to that full lowercase 40-character Git commit ID before `npm run build`, or pass it as a Docker build argument to `frontend/Dockerfile.production`. Verify the link from a signed-out browser and compare the downloaded tree against the build inputs. Rebuild on every change. Forks must point the link in `frontend/src/components/Identity.tsx` to their own matching source and provide an equivalent offer to any remote users outside the web interface. A branch tip or an upstream-only link cannot supply unpublished modifications.
