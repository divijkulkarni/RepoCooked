# CodeGuard AI GitHub Action

Reusable composite GitHub Action for pull request security scanning with minimal permissions (`contents: read`).

## What it does
- Runs real static analyzers: Semgrep (with CodeGuard bundled multi-language rules), Bandit, Ruff, Gitleaks, `pip-audit`, and `npm audit --package-lock-only --ignore-scripts`.
- Redacts detected secret values immediately and never prints secrets to workflow logs.
- Writes a structured JSON findings report (`codeguard-report.json`).
- Publishes a Markdown summary table to the GitHub Actions job summary (`$GITHUB_STEP_SUMMARY`).
- Optionally fails the check when findings meet or exceed `fail-on-severity` (`critical` | `high` | `medium` | `low` | `none`).

## Setup
Copy `example-workflow.yml` to `.github/workflows/codeguard.yml` in your repository. No GitHub Marketplace App installation is required.
