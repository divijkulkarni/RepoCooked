# Environment reference

The Windows installer uses port 8765. The Python launcher alone defaults to 8000. The Linux desktop uses `compose.local.yml`, SQLite and deterministic analysis. Set `REPOCOOKED_PORT` to change the host port. The internal `RC_DESKTOP_CONTAINER` flag is reserved for that loopback-published Docker service. Never set it in a native installation.

Defaults are defined in `backend/app/core/config.py`. Local variables use uppercase setting names. Compose reads the interpolation file but passes only explicitly wired values into services. Adding a key to that file alone does not change a container setting.

| Variables | Meaning and defaults |
|---|---|
| APP_ENV, DATABASE_URL | Development and local SQLite by default. Hardened services use production and a PostgreSQL URL via a secret file. |
| PUBLIC_HOST, RC_PUBLIC_ORIGIN | Bare host and exact HTTPS origin including any nonstandard port. No path or trailing slash. Compose supplies PUBLIC_ORIGIN and CORS_ORIGINS. |
| BIND_IP, HTTP_PORT, HTTPS_PORT | Loopback, 80 and 443. Keep the test host private. |
| GITHUB_APP_ID, GITHUB_CLIENT_ID, GITHUB_APP_KEY_PATH | GitHub App ID, user authorization client ID and absolute path to the protected app key. Do not set a shared GITHUB_TOKEN in production. |
| RC_SECRETS_DIR | Defaults to .local/production-secrets. See [provisioning](PRODUCTION-CANDIDATE.md). |
| RC_API_IMAGE | Shared application image. Use one tested build across API, runner, publisher and worker. |
| QUEUE_WAIT_SECONDS, SCAN_TOTAL_TIMEOUT_SECONDS, ANALYZER_TIMEOUT_SECONDS | 2,700, 300 and 120 seconds respectively. Reassess worker shutdown grace and token expiry before changing. |
| DAILY_SCAN_LIMIT, GLOBAL_QUEUE_LIMIT | Five accepted scans per account in 24 hours, 20 active jobs globally. Backend settings require explicit wiring to override. |
| MAX_ARCHIVE_BYTES, MAX_EXTRACTED_BYTES, MAX_FILE_BYTES | 50 MiB, 100 MiB and 1 MiB. Keep the edge request limit, UI and storage budget aligned. |
| MAX_FILES, MAX_PARSED_FILES | 2,500 imported files and 250 parsed files by default. |
| LOCAL_CONCURRENCY, ANALYZER_CONCURRENCY | Two local scans and two adapters per scan. Hardened services set analyzer concurrency to one. |
| RC_UPLOAD_DIR, TMPDIR | Hardened staging at /uploads and worker snapshots under /snapshots. Do not reuse these directories for other data. |
| DATA_RETENTION_DAYS | Default 30 for publisher cleanup. Local SQLite requires manual retention management. |
| AI_PROVIDER, LOCK_ADVISORIES | Deterministic and false. Remote providers or registry queries can transmit data. |
| WORKER_MEMORY, RUNNER_MEMORY, API_MEMORY | 768m, 1g and 768m respectively. See Compose for CPU and utility caps. |

Use [.env.example](../.env.example) locally or [.env.production.example](../.env.production.example) for the isolated profile. Never print resolved Compose secrets. Validate with `config --quiet`.
