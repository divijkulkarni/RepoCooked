# Local use and privacy

Use RepoCooked on a trusted workstation for projects you own or are authorized to review. The desktop API has no user accounts. Anyone with API access can read saved reports and request operations. Keep it on loopback.

The ingestion path checks URLs, limits archives and filters entries. Authentication is removed across changes of redirect host. Temporary directories are removed on normal cleanup. A crash may leave files behind. External programs run with local permissions. A temporary directory is not a sandbox. Do not run the bundled sample applications or expose the service to strangers.

The database holds findings, bounded excerpts, file paths, dependency metadata and explanations. The desktop has no automatic expiry. Back up and remove obsolete local data manually while the server is stopped. Separate downloads persist until you delete them.

Pattern masking cannot identify every secret. Secret-marked evidence and snippets are withheld from new report exports. Unrecognized values can still appear elsewhere. Treat reports, reviews and CSV files as sensitive. The print summary deliberately excludes paths, excerpts, assignees and notes. Check repository names and tool names before sharing.

Local explanations are the default. A configured external provider can receive analyzer, rule ID, severity, confidence and CWE on explicit explanation requests or when automatic generation is enabled. Dependency tools may contact package registries. Offline review does not require external services.

## Hardened profile

The authenticated API associates repositories, scan status, findings and reports with the GitHub account. The publisher deletes terminal scan rows by creation time after DATA_RETENTION_DAYS (30 by default). This is not a complete account-erasure service. Repository metadata, expired session records pending cleanup, operational logs, backups, browser state and downloaded reports can outlive a scan. Limit access and set a separate retention schedule for each.

The OAuth state lasts ten minutes and is consumed once. Sessions last eight hours and can be revoked by logout. The app user token is held in a session-bound encrypted cookie. Scoped repository access tokens can remain in Redis for up to 50 minutes before consumption. Revoking GitHub access does not remove previous scan results. An authorized comment sends selected data to GitHub.

ZIP files are staged in volatile storage, normally removed on completion or cancellation. The API checks for stale, unreferenced archives older than one hour every minute. Startup or storage loss can require resubmission. Snapshot cleanup also runs in the exclusively locked worker. Neither mechanism certifies secure erasure. See [backup guidance](RECOVERY.md).
