# Local development

The supported launch path for this edition is the root launcher described in the README. The desktop entrypoint serves a Vite build at the same origin as the API.

For hot reload, after the environment is prepared, use two PowerShell terminals from the project root.

```powershell
Set-Location backend
..\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --host 127.0.0.1
```

```powershell
Set-Location frontend
npm run dev
```

Use the Vite URL. Leave VITE_API_BASE_URL empty so the /api proxy also serves the review workspace. A split-origin deployment may require downloading a JSON file and opening it manually.

The optional Compose configuration binds host ports to loopback. It uses PostgreSQL and a separate frontend development process.

## Hardened Linux validation

This is a private rehearsal guide. It has not been executed on a cloud VM. Keep inbound traffic blocked except for approved operators. Do not expose the development Compose stack. Use a disposable x86-64 Linux VM, Docker Engine with Compose v2 and BuildKit, Python 3.12 and a private hostname. Choose a host with measured memory and storage headroom. Do not extrapolate throughput from laptop timings.

1. Copy a reviewed tree to a private directory. Verify checksums and retain the prior images and [backup](RECOVERY.md). Keep unrelated projects and data volumes separate.
2. Follow [credential provisioning](PRODUCTION-CANDIDATE.md) for a fresh project only. Register the exact HTTPS callback. Verify operator ownership, file permissions and certificate trust. Default BIND_IP is loopback. Keep it private. Use a private trusted TLS setup for remote access. Never send credentials through an untrusted certificate.
3. Run from the root with an explicitly named project. Use a different name only for a fresh database. For an existing installation preserve the original name.

```bash
set -euo pipefail
export COMPOSE_PROJECT_NAME=repocooked-validation
export RC_API_IMAGE=repocooked-validation-api:0.6.1
dc=(docker compose --env-file .env.production -f compose.production.yml)
"${dc[@]}" --profile jobs config --quiet
"${dc[@]}" build backend frontend db redis egress
"${dc[@]}" up -d --no-build --wait --wait-timeout 360
"${dc[@]}" ps
"${dc[@]}" images
python3 run_workers.py --no-build --project "$COMPOSE_PROJECT_NAME"
```

Run the last command in a supervised session with Docker access restricted to the host operator. Do not also start a permanent worker. Validate the root, /api/health, /api/auth/me, anonymous 401 and the authenticated callback. Compare docker inspect image IDs with the images scanned by Scout. Validate the worker can use the read-only snapshot and cannot reach the database from the analyzer runner. Stop accepting work before shutdown. Drain jobs, stop the supervisor, then use the same Compose options with `stop`. Never delete volumes for a rollback.

## Controlled load protocol

1. Record VM type, Docker limits, disk space, image IDs, fixture hashes, installed analyzer versions and baseline host memory. Use the same test project, profile and AI settings throughout. Create a synthetic ZIP in a scratch directory with the following command.

```bash
python3 - <<'PY'
from zipfile import ZipFile, ZIP_DEFLATED
with ZipFile("fixture.zip", "x", ZIP_DEFLATED) as z:
    z.writestr("Dockerfile", "FROM scratch\nUSER 1000\n")
    for i in range(40):
        z.writestr(f"src/f{i}.py", f"value = {i}\n")
PY
sha256sum fixture.zip
```

2. Use authorized test accounts and an authenticated browser. Choose Standard, disable AI, select Ruff and build-policy, and use full scans. Measure one cold run and ten sequential submissions, respecting daily quotas across accounts. Repeat with the approved mixed fixture and seven analyzers. Record skipped tools. Never execute fixture scripts.
3. In separate browser profiles submit one job each at the same instant. The database lock should serialize worker execution. Verify same-account overlap is rejected. Cancel a queued job and a running ZIP. Restart the publisher only in this isolated environment and verify queued records survive. Use an invalid syntax fixture for partial coverage.
4. Sample `docker stats --no-stream` and cgroup v2 memory.current, memory.peak, memory.events and cpu.stat every three seconds. Record scratch and upload usage via df, queue time from created_at to started_at, terminal latency, error rate and the count of active jobs. Check unique worker IDs and compare early and late memory peaks. Keep samples outside the repository. Remove cookies and tokens from any exported diagnostics.
5. Stop escalation on memory pressure, OOM, low free disk, non-draining backlog, repeated timeout or reduced coverage. Start with at least the measured single-job peak plus a safety margin. Compare identical workloads and cold/warm runs separately. A small sample cannot support a tail-latency guarantee. Document blocked stages instead of changing limits to force completion.
