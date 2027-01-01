# Architecture

The desktop launcher builds the React UI and uses FastAPI to serve the compiled assets, routes and API on a single loopback port. Vite development with a separate backend is also supported.

```mermaid
flowchart TD
  UI[React dashboard] --> API[FastAPI]
  API --> DB[(SQLite or PostgreSQL)]
  API --> Job[Local background task]
  Job --> Tools[Configured adapters]
  Tools --> Results[Normalized findings]
  Results --> Group[Deduplication and grouping]
  Group --> DB
  API --> JSON[JSON report]
  API --> HTML[HTML report]
  JSON --> Review[Review workspace]
  File[Local report file] --> Review
  Review --> Save[Review JSON or filtered CSV]
  Review --> Print[Print summary]
```

A scan can be queued, running, completed, partial, cancelled or failed. Partial coverage retains available evidence. In desktop mode a local job runner uses persistent state and cancellation leases. The dashboard uses the latest completed run for each repository, across branches. The review comparison instead requires an exact branch match.

The risk score is a heuristic. TF-IDF similarity groups related findings. The experimental outlier model uses file metrics. Neither validates a vulnerability. The AI count excludes deterministic explanations. The API stores local and generated explanations separately in its summary counters.

The standalone reader has no backend dependency. Its generated HTML contains a hash-restricted script and stylesheet. Session edits live in memory. Saved reviews wrap the original JSON and an ordered list of decisions. Reordering the original findings manually will invalidate that association.


## Local release changes

FastAPI serves the React application and JSON API on one loopback origin. SQLAlchemy persists repository identity, scan state, results and review decisions. The CLI uses the same scan service with a temporary SQLite database.

## Local lifecycle

Submission records validated options. A conditional database update awards a queued job to one worker. The worker renews a 45-second lease. Every result commit checks current ownership. Cancellation invalidates the claim and signals active tools. The recovery loop retries interrupted jobs with bounded backoff. Work may repeat after interruption. An expired claim cannot publish results over its successor. Use one API instance for local concurrency limits.

## Analysis

Ingestion hashes imported files and records size and origin during the initial read. Tree-sitter and lockfile parsers consume the bounded snapshot. Tool eligibility depends on file hashes, rules, executable metadata, selected tools and settings. Custom Semgrep configurations disable reuse. Changed manifests invalidate the snapshot. Checksum mismatches trigger full work. Verify mode returns full output even on disagreement. External advisory checks rerun.

Context, severity, deduplication and clustering are rebuilt after analysis. Stable export groups omit line numbers and preserve the original exact fingerprint alongside them. Decisions remain separate from evidence. Dashboard queries select the latest completed scan per repository. The one-second owner cache is invalidated on local writes.

The legacy socket runner has protocol tests. It is separate from the Celery worker and the offline Docker adapter. Restoration does not activate the old service in Compose.


## Hardened Standard profile

```mermaid
flowchart LR
  U[Browser] --> E[Caddy HTTPS]
  E --> A[FastAPI and GitHub sessions]
  A --> D[(PostgreSQL)]
  A --> Z[Private ZIP staging]
  D --> P[Publisher]
  P --> B[(Redis)]
  H[Host supervisor] --> W[One-shot Celery worker]
  B --> W
  Z --> W
  W --> D
  W --> S[Scratch snapshot]
  S -->|Read only| R[Analyzer runner]
  W <-->|Unix socket| R
  R --> G[Advisory relay]
```

The publisher sends only the oldest eligible job and reconciles state every three seconds. A transaction-scoped PostgreSQL lock serializes workers. The worker executes a bounded child and exits after a claim. A host supervisor launches the next container without mounting a Docker socket into app services. The runner receives no API or database credentials. The API and worker have separate network paths for GitHub and integrations. Only the edge publishes ports. See [operational limits](LIMITATIONS.md).

## Quantum Readiness

```mermaid
flowchart TD
    A[Scanner or API] --> B[Durable local job and cancellation lease]
    B --> C[Bounded ingestion and dependency parsing]
    C -->|Standard or Comprehensive| D[Security analyzers and risk score]
    C -->|Quantum or Comprehensive| E[Cryptographic discovery]
    F[Prior completed branch snapshot] -->|Validated file reuse| E
    E --> G[Versioned policy and readiness estimate]
    G --> H[Quantum inventory and asset tables]
    H --> I[Owner-scoped paged API and CBOM]
    I --> J[Lazy workspace and compact dashboard summary]
    H --> K[JSON and SARIF]
    D --> K
```

Local ingestion checks the file size before opening it and reads at most one additional byte to detect growth. Fresh quantum discovery verifies each bounded read against its ingestion digest. The existing local database lifecycle creates the two additive tables. A scan ID links the profile, summary, cache snapshot and ordered assets. Comprehensive results share job completion. Standalone discovery returns before conventional tools, advisory calls and AI analysis. The CLI uses a temporary database for a single run.

Reuse requires the same repository, branch, relative path and content hash. The cache signature includes the module source, policy, parser versions and relevant ingestion settings. A checksum guards against accidental snapshot damage. Removed paths disappear and package evidence is recomputed. A full run remains available. Discovery shares the worker process and cooperative cancellation. It adds no privileged service, external provider or GPU requirement.
