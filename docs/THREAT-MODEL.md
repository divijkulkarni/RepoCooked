# Local threat model

Protect host credentials, source, availability, ownership and result integrity. Trust the installed application, OS account and analyzer binaries. Treat archives, package metadata, analyzer output, browser input and AI output as untrusted.

| Boundary | Controls | Residual risk |
|---|---|---|
| GitHub | Exact HTTPS hosts, DNS checks, validated redirects, cross-host credential stripping, no environment proxy | Address changes after validation remain possible |
| Input | Reject traversal, duplicate paths, control characters, excessive depth and sizes. Prune links and reject linked roots | Concurrent changes to local source trees can race checks |
| Native tools | Argument arrays, temporary homes, filtered environment, bounded output, deadlines and Windows Job Objects | Tools retain user permissions. Scratch polling can overshoot. Host parsers share the API process |
| Offline runner | Pinned image, no pulls, non-root, no external network, read-only source, bounded temporary storage and resources | Live verification pending. Ingestion and metadata parsing remain on the host |
| API | Desktop Host validation, local rate and payload limits, conditional commits and owner checks | Loopback users share one identity. Protect databases and reports |
| AI and registries | Metadata-only prompts, secret bypass, validated output and deterministic fallback. OSV rejects redirects | Package coordinates can be private. Redaction is imperfect |
| CI | Read-only contents, no persisted checkout credentials and pinned action commits | Pull requests can change build code. Use isolated hosted workers without secrets |

Before trusting an image, test effective UID, read-only mounts, outbound denial, credential absence, process and memory ceilings, timeout, missing-image behavior and cancellation cleanup with inert fixtures. Check descendants as well as the parent process.

## Quantum inventory

Untrusted inputs include parser candidates, PEM and public certificate files, package names and relative paths. The analyzer uses bounded reads and traversal, controlled evidence labels, scoped queries and shared worker cancellation. Raw source and private key contents are excluded from inventory evidence. Paths and component names can still disclose sensitive structure. Review exported files before sharing.

Static parsing runs inside the local worker. A changed file size during local copy aborts ingestion. A digest mismatch on fresh inventory reads marks coverage incomplete. These checks do not provide an atomic snapshot of a changing directory. A native parser failure can affect that process. Cooperative deadlines cannot interrupt a single stalled native call. Keep parser dependencies current. A valid CBOM schema does not validate the underlying cryptography. Live container isolation remains unverified.
