# RepoCooked setup

For local Windows use, run `python launch.py --rebuild` in the project root. Local mode supports feedback and public/sample scans. Keep it on loopback. The following setup enables private repository and pull request access, GitHub sign-in, and the production queue.

## GitHub App and production workers

1. Use a private staging host with Python 3.11+, Docker Compose v2, DNS and HTTPS. Back up existing PostgreSQL data before upgrading. The API runs migrations on startup. Use a separate database from local SQLite.
2. Register a GitHub App with homepage `https://YOUR_HOST` and callback `https://YOUR_HOST/api/auth/callback`. Request repository Contents read, Metadata read and Pull requests read (write only for explicitly authorized inline commenting). Webhooks are unnecessary. Install it on the repositories to review. Create a client secret and download the PEM private key outside this project. Give the backend container user read access to the mounted secret.
3. For a **fresh database**, create a private operator directory and restrict access to the account running Docker. Copy `.env.production.example` to `.env.production`. For a nonstandard external HTTPS port set RC_PUBLIC_ORIGIN to the exact HTTPS origin including the port, without a path or trailing slash. Use the same origin in the OAuth callback registration. The reverse proxy replaces the rate-limit header with the immediate peer address. Peers behind a shared proxy may share a quota. Set PUBLIC_HOST without a scheme, GITHUB_APP_ID, GITHUB_CLIENT_ID and GITHUB_APP_KEY_PATH. Keep the PEM outside all build contexts. Run `python docker/create-secrets.py` to provision .local/production-secrets. It prompts privately for the OAuth secret and optional Groq key, and refuses to replace an existing directory. Keep the files out of version control. Restrict the host ACL and verify non-root containers can read their assigned files. Compose file secrets depend on host filesystem protection.

   **Existing installation:** first identify the original project name, networks and volumes. Preserve the original project name with COMPOSE_PROJECT_NAME in the environment for both Compose and run_workers.py. Never point this stack at the development database. The new default project name is repocooked-production. Never regenerate credentials for an existing cluster. Migrate the existing settings to separate files named db_password, app_password, database_url, redis_password, session_secret, github_client_secret and groq_api_key in RC_SECRETS_DIR. Use an empty file for an unused optional Groq key. Provide a unique random broker secret of at least 32 characters, without whitespace. Existing data directories skip init-app.sql. A database administrator must provision the application role, transfer required object ownership, verify SCRAM rules and test the new URL against a restored copy first. Check Caddy volume access as UID 1000 before upgrading. Plan a maintenance window with a tested backup.

4. From the project root, validate and build the stack. Ports default to loopback. There is no public deployment step in this procedure.

```sh
docker compose --env-file .env.production -f compose.production.yml --profile jobs config --quiet
docker compose --env-file .env.production -f compose.production.yml build backend frontend db redis egress
docker compose --env-file .env.production -f compose.production.yml up --no-build -d --wait
python run_workers.py --no-build
```

Run one supervisor per stack. Stop it first with Ctrl+C after draining work. Then run `docker compose --env-file .env.production -f compose.production.yml stop`. Use `up --no-build -d --wait` and restart the supervisor to resume. Do not remove volumes. Back up PostgreSQL with pg_dump in custom format and test pg_restore into a new empty database. See the local engineering report for the verified procedure.

Keep the last command running under a host process supervisor. Each instance starts one disposable worker at a time. Without it, scans can wait until the queue deadline and then fail. Stop the supervisors before shutting down Compose. Docker access stays on the host. The API and publisher have no Docker socket.

5. Sign in again after switching from an OAuth App. In Scanner, enable GitHub App and enter the HTTPS repository URL. For branch scans, omit PR number. For PR review, enter an open PR number from the same repository. The full head commit is scanned. Open a non-secret finding on a changed line, choose **Post inline comment** and confirm. GitHub publishes severity and rule ID as the signed-in reviewer. A changed head requires a new scan. GitHub rejects lines outside the diff. Check the thread before retrying after an uncertain network response.

## Local GitHub sign-in verification

Use a dedicated private GitHub App, not a shared personal token. In the isolated local profile set `PUBLIC_HOST=localhost`, `BIND_IP=127.0.0.1`, `HTTP_PORT=18081`, `HTTPS_PORT=18444` and `RC_PUBLIC_ORIGIN=https://localhost:18444`. Register the same HTTPS homepage and `https://localhost:18444/api/auth/callback`. Disable webhooks, device flow and automatic authorization on installation. Start sign-in from RepoCooked so the browser has a valid state cookie. Basic identity testing needs no repository installation. Only install on a controlled repository if separately testing repository access.

Use a browser that trusts this stack's TLS identity. Never disable certificate verification for live sign-in. Visit `/api/auth/me` before login and confirm false. Protected history at `/api/scans` must return 401. Open `/api/auth/login` and verify the GitHub application before approving. A successful callback redirects to `/dashboard`. Reload and verify the authenticated session and history. Check Secure, HttpOnly and SameSite=Lax without copying values. A separate browser profile must remain anonymous. Sign out from the sidebar, verify protected requests fail, then sign in again. Do not share callback URLs, raw request headers or session data.

State expires after ten minutes and can only be consumed once. Invalid state returns 400. Denial with valid state returns 403. A provider transport failure returns 502. Start a fresh login after failure. Login and installation are separate. The development profile on port 5173 cannot verify this flow.

## Queue behavior and privacy

PostgreSQL stores pending job options. The publisher reconciles queued IDs every three seconds and reconsiders the oldest unclaimed job after a 60-second dispatch marker expires. Celery claims each ID atomically. Each worker runs one claimed scan, enforces a five-minute default deadline, exits and is removed. The publisher marks interrupted jobs failed after the deadline plus one minute. Restart failed scans manually.

The App user token lives in an encrypted, session-bound HttpOnly cookie. A read-only, repository-scoped installation token is held separately in Redis until consumed or for 50 minutes. Redis restart or a long queue can expire that grant. Resubmit the scan in that case. Keep Redis private and isolated. Reports and excerpts remain accessible to the scanning account through retention even if GitHub access changes. Production retention defaults to 30 days. Local deletion is manual.

Workers have database and Redis connectivity, outbound network access and optional AI credentials. Workers ingest and parse files, while analyzer adapters run across a bounded Unix socket in a separate runner. That container has no application secrets, mounts snapshots read-only and can only request registry access via the internal CONNECT relay. It shares neither the data network nor the Docker socket. The runner is long-lived. A compromise could affect later jobs and the worker still handles untrusted input. Use one trusted tenant per stack until isolation is reviewed. Treat the host and workers as trusted infrastructure. Before public access verify container resource limits, egress controls, credential isolation, retention, backups, real OAuth login/logout, access revocation, cross-account isolation and PR posting on a test repository. The Compose stack has not been certified for hostile workloads.

## Feedback prioritization

Open a finding and select **Actionable** or **False positive**. Change or clear labels as needed. Return to scan results to refresh ranking. The app uses up to 2,000 recent labels per account, keeping the latest per repository and fingerprint. After 20 distinct findings with at least five examples of each class, logistic regression learns from rule ID, analyzer, confidence, category and severity. It refits when findings are requested. The ranking combines 75% heuristic risk and 25% estimated actionability within each severity. Those defaults are design choices. No real-world accuracy has been established. Raw risks, severities and exported evidence stay unchanged. Deleting scans also removes their feedback.
