# Local use and privacy

Use CodeGuard on a trusted workstation for projects you own or are authorized to review. The API has no user accounts. Anyone with API access can read saved reports and request operations. Keep it on loopback.

The ingestion path checks URLs, limits archives and filters entries. Authentication is removed across changes of redirect host. Temporary directories are removed on normal cleanup. A crash may leave files behind. External programs run with local permissions. A temporary directory is not a sandbox. Do not run the bundled sample applications or expose the service to strangers.

The database holds findings, bounded excerpts, file paths, dependency metadata and explanations. DATA_RETENTION_DAYS is informational. There is no scheduled expiry. Back up and remove obsolete local data manually while the server is stopped. Separate downloads persist until you delete them.

Pattern masking cannot identify every secret. Secret-marked evidence and snippets are withheld from new report exports. Unrecognized values can still appear elsewhere. Treat reports, reviews and CSV files as sensitive. The print summary deliberately excludes paths, excerpts, assignees and notes. Check repository names and tool names before sharing.

Local explanations are the default. A configured external provider can receive analyzer, rule ID, severity, confidence and CWE on explicit explanation requests or when automatic generation is enabled. Dependency tools may contact package registries. Offline review does not require external services.
