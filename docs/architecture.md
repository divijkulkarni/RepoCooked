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

A scan may be queued, running, completed or failed. One completed tool is sufficient for completion. The progress label and analyzer statuses distinguish partial results. Jobs run inside the API process. Stopping it can leave unfinished rows. The dashboard uses the latest completed run for each repository, across branches. The review comparison instead requires an exact branch match.

The risk score is a heuristic. TF-IDF similarity groups related findings. The experimental outlier model uses file metrics. Neither validates a vulnerability. The AI count excludes deterministic explanations. The API stores local and generated explanations separately in its summary counters.

The standalone reader has no backend dependency. Its generated HTML contains a hash-restricted script and stylesheet. Session edits live in memory. Saved reviews wrap the original JSON and an ordered list of decisions. Reordering the original findings manually will invalidate that association.
