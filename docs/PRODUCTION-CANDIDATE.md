# RepoCooked production candidate — not approved for public traffic

This release adds GitHub OAuth, signed eight-hour cookies, account-scoped repositories/scans/findings/reports, PostgreSQL queue, a single worker container, per-account scan quotas (5 per rolling 24h, one active), global queue cap (20), in-process authenticated API throttling (120/minute), 30-day terminal scan retention, and Caddy HTTPS production frontend. Manual AI refresh is disabled in production to limit costs. Local mode remains unauthenticated and must never be exposed publicly. Use a new production database, not your local scan history.

## Setup (private staging first)
1. Provision a Linux Docker host with Compose v2, DNS and a domain. Restrict staging access at the firewall or VPN. Do not expose the development compose stack.
2. Create a GitHub OAuth App with homepage `https://YOUR_HOST` and callback `https://YOUR_HOST/api/auth/callback`.
3. Copy `.env.production.example` to `.env.production`. Generate separate random hex values using `python -c "import secrets; print(secrets.token_hex(32))"`. Set the database password in both fields, set a different session secret, OAuth credentials and hostname. Keep this file private. Optional Groq key; deterministic is the default.
4. Run `docker compose --env-file .env.production -f compose.production.yml config --quiet`, then `docker compose --env-file .env.production -f compose.production.yml up --build -d`.
5. Inspect logs and health. Do not publish until the following gates pass.

## Mandatory release gates (not verified here)
- Run original backend/frontend tests and frontend production build; run migrations on a fresh PostgreSQL database and backup/restore test.
- Verify OAuth login/logout, invalid/replayed state, expired/tampered cookies, origin checks, and two separate accounts scanning the same repository. Verify cross-account access denied for every ID endpoint, dashboard, baseline and downloads.
- Verify quota races, queue persistence across API restart, worker crash and timeout cleanup, retention and database health. Worker restart marks interrupted scans failed, not automatically retried.
- Verify all six analyzers in container, Groq privacy and reports. Confirm memory/disk/process limits under load. Configure host firewall and outbound allowlist (GitHub, advisory registries and chosen AI provider), block metadata/private networks, and use stronger per-job sandboxing before public launch. Current worker is a shared container with database credentials, not a hardened per-job sandbox. Analyzer subprocesses have scrubbed environment but share worker filesystem and network. Do not treat container limits as a security boundary against arbitrary code execution.
- Add edge/IP throttling for unauthenticated endpoints, DDoS protection, monitoring, backup scheduling, privacy/terms and feedback. Current request throttling is per process and resets on restart; signed cookies are not server-revocable before expiration. Offline review storage remains browser-local; do not use shared browsers for sensitive reports.
- Verify real HTTPS, domain, OAuth callback, and staging load tests before opening access. No live deployment or public launch has been performed.

## Validation performed in this environment
Python compileall passed; two new authentication unit tests passed; YAML parsed. Full tests, Docker builds, PostgreSQL migration execution, OAuth and live security verification were not run here (missing dependencies, Docker and credentials). This is a candidate, not a certified production release.
