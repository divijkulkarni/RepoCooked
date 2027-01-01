# Quantum Readiness

The local v0.6.0 development build adds a separate workspace for migration planning. In **Scanner**, choose **Post-Quantum Readiness** for inventory alone or **Comprehensive** to run both analyses. **Standard** remains the default. A conventional risk score and a quantum readiness estimate answer different questions and never get averaged.

Open **Quantum Readiness** and select a completed scan. Each view has a stable address under `/quantum/`. Append `?scan=<scan-id>` to revisit a specific result.

| View | Path | What to check |
|---|---|---|
| Overview | `overview` | Score deductions, coverage and distribution |
| Cryptographic Inventory | `inventory` | Search paths and labels, filter by category and inspect confidence |
| Quantum Risk Analysis | `risk` | Review transition candidates separately from classical observations |
| Migration Advisor | `advisor` | Confirm the operation before choosing a replacement |
| Crypto-Agility | `agility` | Identify how many files may need coordinated changes |
| CBOM and Reports | `reports` | Download an inventory for review or integrate with other tools |

## Evidence and boundaries

The analyzer inspects selected API calls and imports in Python, JavaScript, TypeScript, Java, Go, Rust, C and C++. Tree-sitter parses candidates after a text prefilter. Selected TLS directives, SSH public keys, PEM headers and certificate metadata add context. Package evidence comes from a curated library list and the existing manifest and lockfile graph. A package can be declared, direct, transitive or of unresolved depth. An import or dependency alone cannot establish use.

Review relative paths, line numbers where available, evidence labels and confidence. The module does not export source snippets or key values. Treat paths as sensitive. It does not run the target, connect to a TLS endpoint, parse private key material or change cryptographic code. Dynamic dispatch, wrappers, generated code, multiple certificates in a bundle and unfamiliar providers can hide usage. A matching name may refer to a local implementation. Check the provider, protocol, operation and deployed version before scheduling changes.

## Interpretation of policy 2026.2

This is RepoCooked's versioned planning heuristic. NIST publishes the standards linked below. The categories, weights and score are local design choices.

| Category | Base cost | Interpretation |
|---|---:|---|
| transition | 65 | Review classical public-key operations such as RSA and ECDH |
| symmetric-review | 20 | Review parameters of symmetric, hash and derivation operations separately |
| unknown | 45 | Resolve missing context or an unrecognized provider |
| hybrid | 25 | Verify the named combination, negotiation and downgrade handling |
| standardized | 10 | A standard algorithm name was observed. Check implementation and parameters |
| classical-review | excluded | Investigate MD5 and SHA-1 purpose independently |

For each observation except imports, dependencies and classical reviews, add 10 for transition key agreement or transport and 8 for confidence below high. Deduct the rounded mean cost from 100. Also deduct the rounded value of `20 × (1 − checked / max(1, eligible + skipped + unsupported))` and two points per additional file containing transition evidence, capped at ten coordination points. Floor the result at zero. File spread is a proxy for coordination effort. It cannot measure provider interchangeability. Unsupported counts cover selected recognized extensions only. The denominator does not represent every file in the repository.

No estimate is shown with unknown observations alone, without scorable evidence or when the analyzer flags a partial or capped result. A higher estimate cannot establish quantum safety, regulatory compliance or cryptographic correctness. Review data sensitivity, retention and potential capture independently before assessing harvest-now-decrypt-later exposure.

For key establishment, evaluate [ML-KEM in FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) through an appropriate protocol. For signatures, evaluate [ML-DSA in FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) or [SLH-DSA in FIPS 205](https://csrc.nist.gov/pubs/fips/205/final). Test interoperation, size limits, trust chains and rollback. Consult the [NIST transition FAQ](https://csrc.nist.gov/projects/post-quantum-cryptography/faqs) and [hash policy](https://csrc.nist.gov/projects/hash-functions/nist-policy-on-hash-functions).

## Limits and next steps

Shared ingestion and job deadlines still apply. Discovery bounds include 256 KiB per candidate, 100 observations per file, a traversal budget and 3,000 inventory rows per job. Partial results and snapshots above 10,000 file hashes are ineligible for reuse. Malformed public metadata marks the inventory partial. Check skipped files and dependency coverage even when a score is present. Policy 2026.2 lowers confidence for unresolved selectors and withholds a score when every active observation is unknown. Prior stored scans keep their original policy version.

Planned work includes broader provider resolution, labeled real-world evaluation, more protocol and certificate formats, and stronger evidence for crypto-agility. Runtime negotiation, automatic migration and certification are outside this release.
