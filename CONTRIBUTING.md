# Contributing

Start with [native setup](README.md#quick-start). Describe the problem and include a reproducer using synthetic or public input. Preserve the local workflow and branding. Contribute original RepoCooked code under [AGPL-3.0-only](LICENSE). Submit only work you have the right to license on those terms. Identify third-party sources, preserve copyright and license notices, and update [third-party notices](THIRD_PARTY_NOTICES.md) and browser attribution when applicable. Do not import vendor scanner rules without review. Keep build instructions and the [network source offer](README.md#source-code-link) current.

Install all Python analyzer requirements and make Gitleaks available on PATH. Install jsonschema and the JSON validation extra of cyclonedx-python-lib. Run these checks in a clean virtual environment.

~~~sh
python -m pip check
cd backend
ruff check .
ruff format --check .
python -m pytest -q
python restart_check.py
python parity_check.py
python validate_exports.py
python validate_cbom.py
cd ../frontend
npm ci --ignore-scripts
npm run lint
npm test
npm run build
npm audit --audit-level=high
cd ..
python -I backend/repocooked.py scan . --config repocooked.toml
~~~

Document coverage gaps, migration effects and benchmark changes. Never attach real scan data or confidential logs. Follow [SECURITY.md](SECURITY.md) for sensitive findings.

The [workflow](.github/workflows/checks.yml) runs separate native, frontend, secret and container checks. Require the release-gate status in branch protection before publishing. A passing file-presence check is only one step in license review. Do not grant write tokens or inject service credentials for pull requests. A known advisory may block the gate even when tests pass. Investigate instead of suppressing the alert.
