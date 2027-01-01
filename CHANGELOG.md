# Changelog

## Unreleased

### 0.6.1 release candidate

- Added standalone ZIP ingestion, storage admission, integrity checks and account-scoped cancellation reconciliation.
- Added explicit partial scan status, resource-aware scheduling, bounded Windows Semgrep retry and job-root targeting.
- Verified one-shot worker replacement, queue expiry, cross-process locking and snapshot cleanup. Preserved separate local quantum and security results.
- Hardened callback origin validation and preflight checks for actual central directory records on uploads and GitHub archives.
- Added isolated image checks and release gates. Live OAuth and outstanding dependency findings remain open.
- Licensed application source under AGPL-3.0-only. Added browser notices and a revision-aware Source Code link. Third-party packages and Redis retain their own licenses.

### v0.6.0-dev.0 (local)

- Fixed local session checks, Unicode report downloads, review control labels and mobile chart overflow.
- Corrected public ECC metadata, DSA signature recognition, dynamic hash selection and lookalike helper names. Withheld scores for unknown-only input and malformed public metadata.
- Bounded small file reads by observed size, checked fresh inventory digests and made benchmark cleanup exception-safe. Benchmarks now wait for jobs claimed by recovery.

- Added an independent quantum profile and a comprehensive profile sharing job recovery, ingestion and cancellation.
- Added a [Quantum Readiness workspace](docs/QUANTUM.md), scoped inventory endpoints, incremental evidence reuse and versioned planning estimates.
- Added CLI and browser CBOM downloads, JSON and SARIF integration, validation tests and CPU and memory benchmarks.
- Reduced repeated filesystem metadata queries during local ingestion.


- Local CLI, comparison, severity gates, policy files and export checks.
- Restored the earlier runner utilities and adapted regression tests.
- Added request IDs, structured events, bounded API writes and readiness.
- Fixed a Windows Semgrep scratch path failure and tightened cache validation.
- Added dismissal reasons, risk history, CVE aliases and CVSS vectors.
- Added contributor guidance, real screenshots and a proposed CI workflow.

Local SQLite initialization adds a nullable triage reason. Managed schemas use revision 0005_reason. Review security limitations before upgrading.
