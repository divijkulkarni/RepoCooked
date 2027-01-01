# Roadmap

## Release gates

1. Resolve licensing with the owner and review all differences from upstream.
2. Run the Linux and hosted CI jobs. Verify the actual Docker image against the isolation checklist.
3. Repeat concurrent measurements under controlled load. Reconcile the legacy runner and Celery designs separately before any hosted use.

## Future work

- Expand the [Quantum Readiness preview](docs/QUANTUM.md) with provider resolution, supported protocol formats and independently labeled evaluation repositories.
- Measure cold and warm performance with high cryptographic density and larger lockfiles before adjusting limits.


- Resolve additional lockfile formats, workspaces and conditional dependencies.
- Expand incremental parity corpora and cross-scan identity for renamed files.
- Add repository-specific history filters. Evaluate Recharts 3 with visual regression tests.
