# Analyzer and language matrix

| Standard adapter | Main inputs | Coverage boundary |
|---|---|---|
| Bandit | Python | AST security checks. Syntax failures can produce partial results. |
| Ruff | Python | Configured lint rules only. |
| Semgrep | Python, JavaScript, TypeScript, Java, Go, PHP, C, C++ | Selected bundled rules only. Language eligibility does not imply complete rule coverage. |
| Gitleaks | Imported text | Pattern-based secret detection on the snapshot. No full Git history in repository scans. |
| pip-audit | Supported pinned Python requirements | Network advisory lookup. No project installation. |
| npm audit | Supported npm lockfiles | Registry results depend on lockfile content and availability. |
| Build policy | Dockerfiles and GitHub workflows | Selected image and action reference checks. No build execution. |

Local Standard performs conventional analysis. Quantum uses the independent [cryptographic inventory](QUANTUM.md) and skips Standard tools. Comprehensive invokes both and preserves distinct scores. The hardened queue currently permits Standard only. Parser support for a language or lockfile does not imply a dedicated vulnerability analyzer. A skipped or unavailable tool provides no clean bill of health. Inspect both imported file counts and per-tool statuses.
