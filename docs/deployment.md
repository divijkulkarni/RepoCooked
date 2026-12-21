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

The optional Compose configuration binds host ports to loopback. It uses PostgreSQL and a separate frontend development process. Its container images and the GitHub Action were not exercised in this rebuild. Inspect and verify third-party dependencies and any downloaded binaries before using those paths. Do not publish the stack as a public service.
