# Security reporting

Report privately to the repository maintainer. Use [private vulnerability reporting](https://github.com/divijkulkarni/RepoCooked/security/advisories/new) if enabled. Otherwise request a private contact in a public issue without disclosing details.

Provide the revision, platform, execution mode, expected result, potential impact and a minimal inert reproducer. Omit credentials, private code, database files and customer data. Revoke exposed credentials and review their usage before sharing diagnostics.

No supported release or response schedule has been declared. Read the [threat model](docs/THREAT-MODEL.md) before processing external repositories.

## Release boundaries

Keep desktop access on loopback. Its API does not authenticate users. Do not run repository scripts, package install hooks or builds on uploaded code. Only use controlled fixtures on a workstation. Treat reports as sensitive even after masking. Keep private keys and environment files outside Git and Docker contexts.

The hardened Compose profile uses an HTTPS edge, account-scoped sessions, a serialized queue and an isolated analyzer service. It still has unresolved package matches and has not been approved for public traffic. See [limitations](docs/LIMITATIONS.md) and [retention](docs/security-and-privacy.md). Re-audit exact image IDs before distribution. Never publish a finding or private repository contents through a public issue.
