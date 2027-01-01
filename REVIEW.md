# RepoCooked production candidate review • 23 December 2026

**Decision — private staging only.** This is a targeted defensive review and tested patch for the uploaded archive. It contains no Git history. Its worker layout differs from the later hardening merge described as 633b688. The patch was checked against the uploaded archive only. Preserve newer sandbox, outbound network and quota code when integrating.

Input SHA-256 `ef2293187748f9d586c11fdd0308b20df5ef74abd8e2aef94831c9faa9bd31a4`

## Findings and changes

| Priority | Source in this candidate | Observed behavior and disposition |
|---|---|---|
| Release blocker | backend/app/worker.py and compose.production.yml | Scans use subprocesses in one worker with database access. The worker now receives empty values for OAuth client details and the session signing key. The shared database role and optional provider key remain. Verify dedicated isolation and network policy on the newer branch. |
| High | backend/app/core/production.py, issue, resolve and logout | Logout used to clear only the browser cookie. The patch stores token digests with expiry, consumes OAuth state atomically, and revokes sessions on logout. Anonymous login starts are capped at 120 per minute per process. This shared cap can delay everyone during a spike. Use edge throttling in staging. Expired records are cleaned on issuance. |
| High | backend/app/api/routes.py, create_scan | A previously unseen repository committed before quota validation. The new transaction flushes the repository and commits it together with an admitted scan. Unknown tool names are rejected before queue admission. |
| High | backend/app/core/config.py and api/routes.py | Environment names are restricted to development, local, test or production. Invalid retention, timeout and queue values now fail validation. Database failures return HTTP 503 so a degraded instance fails the existing health probe. |
| Medium | frontend/src/pages/ScanResultsPage.tsx and backend/app/services/report_service.py | Completed analyzers can cover only the files admitted at import. The live results and HTML now show recorded exclusions. JSON adds scan.import_coverage separately from scan.coverage. Older scans can lack counts. Standalone preview HTML is historical. |
| Medium | backend/app/services/scan_service.py, lines 245–294 | A partial analyzer result can still mark a scan completed. Scores are heuristic. The three feedback and ranking models listed in the scan summary are interface-only. Keep coverage visible when comparing scores. |

## Verified scope limits

- backend/app/core/config.py defaults to 50 MiB compressed, 100 MiB extracted, 2,500 files and 1 MiB per file. The 250-file cap in intelligence/ast_parser.py applies to parsed complexity metrics. It does not cap all scanners. intelligence/dependencies.py returns up to 200 dependency items by default.
- The bundled Semgrep file has 18 rules. Gitleaks uses directory mode with a no-Git fallback. Historical commits are outside this scan. The service scans snapshots without running the target application. Runtime behavior and business authorization remain unverified.
- The shipped production settings allow public repositories only. Local development has no authentication. Keep it private.

## Evidence

Python 3.12.16, Node 24.24.0. Final run passed 126 backend tests with one pytest dependency deprecation warning, 26 frontend tests, TypeScript checking and the Vite build. Bandit was run from an isolated virtual environment because analyzer subprocesses disable user-site packages. New tests cover two-account read boundaries, rejected scan rollback, logout, mocked OAuth callback replay, degraded readiness, configuration, tool selection and file exclusions. HTTP tests use SQLite and substitute the PostgreSQL advisory lock. They do not demonstrate concurrency guarantees.

Fresh SQLite migration succeeded. Alembic PostgreSQL SQL through 0003 ran on embedded PGlite PostgreSQL 19, including a separate one-use delete check. Native PostgreSQL sockets were blocked and Docker was absent. The production target is PostgreSQL 16. Compose YAML and worker overrides were checked statically.

The bundled Python benchmark gave Bandit 1.9.4 and Ruff 0.17.8 each eight true positives and eight true negatives with no misses on these fixtures. Semgrep was unavailable. See docs/review-benchmark.json. The benchmark tests expected rules on synthetic examples. It cannot establish accuracy across real projects or languages.

## Integration and release

1. Start on a clean review branch. The separate patch and full source contain the same changes. Use one. Check the patch with git apply --check before applying. Reconcile overlapping edits manually if using newer code. Confirm the Alembic parent and revision IDs against that branch.
2. Back up the staging database. Run alembic upgrade head in backend before restarting API and worker. Existing users must sign in again. Rollback requires matching code and schema. The 0003 downgrade removes session data. Keep the backup for recovery.
3. In backend run python -m pytest -q and python -m app.benchmark. In frontend run npm ci, npm test and npm run build. See docs/PRODUCTION-CANDIDATE.md for deployment prerequisites.
4. Before public release, validate isolation, restricted outbound access, real GitHub OAuth over HTTPS, PostgreSQL 16 simultaneous admissions, worker termination and recovery, retention, restore, all six tools and provider privacy. No external service or public deployment was used for these tests.
