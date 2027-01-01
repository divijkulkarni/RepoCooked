# Release limitations

- Keep this version in controlled evaluation. Outstanding findings affect Debian Perl, the Caddy Go build, npm tooling and the Semgrep dependency set. A package match is a reason to investigate. The security team has not granted any exception.
- The desktop runs tools as the current user. Use loopback and trusted fixtures. The local download has no authentication. Other local users can access it. Live OAuth is a separate advanced-profile requirement.
- Production-mode scanning accepts Standard only. A privileged host supervisor must remain active for worker replacement. Starting the jobs profile once does not maintain a pool.
- In the advanced profile the upload mount is temporary. A lost ZIP is reported as failed and requires re-upload. One active job per account and a shared serial worker constrain throughput. Queue latency includes container startup.
- No service-level target or large multi-user capacity has been validated. Docker Desktop measurements include local VM overhead. Validate the Linux installation on a clean host. Hosted infrastructure testing is outside the desktop release scope.
- Excluded files, language coverage, erased context, unavailable advisories and parser failures can affect accuracy. Separate quantum estimates cannot certify safety or compliance.
- The [AGPL-3.0-only grant](../LICENSE) is for application source. Redis 7.4 is separate. Binary and container redistribution require additional component review. See [notices](../THIRD_PARTY_NOTICES.md).
