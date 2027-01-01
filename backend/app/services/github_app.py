"""GitHub App access. OAuth authenticates the reviewer. Jobs get read-only access."""

import base64
import hashlib
import re
import time
from pathlib import Path
from urllib.parse import quote

import httpx
import jwt
from cryptography.fernet import Fernet, InvalidToken
from fastapi import HTTPException


def vault(cfg, session):
    key = hashlib.sha256(
        ("github:" + cfg.session_secret + ":" + session).encode()
    ).digest()
    return Fernet(base64.urlsafe_b64encode(key))


def user_token(cfg, request):
    if cfg.app_env != "production" or not cfg.github_app_id:
        raise HTTPException(403, "GitHub App access is disabled.")
    try:
        return (
            vault(cfg, request.cookies["rc_session"])
            .decrypt(request.cookies["rc_github"].encode(), ttl=28800)
            .decode()
        )
    except (KeyError, InvalidToken):
        raise HTTPException(401, "Sign in with the GitHub App again.") from None


def api(token, path, data=None):
    try:
        response = httpx.request(
            "GET" if data is None else "POST",
            "https://api.github.com" + path,
            headers={
                "Authorization": "Bearer " + token,
                "Accept": "application/vnd.github+json",
            },
            json=data,
            timeout=10,
            follow_redirects=False,
        )
        if response.status_code in (401, 403, 404):
            raise HTTPException(
                403,
                "Check your GitHub access and the App installation for this repository.",
            )
        if response.status_code == 422:
            raise HTTPException(
                422,
                "GitHub rejected the review. Check that the line is in the current diff.",
            )
        response.raise_for_status()
        return response.json()
    except (httpx.HTTPError, ValueError):
        raise HTTPException(502, "GitHub request failed.") from None


def prepare(cfg, request, repo, branch, pr):
    user = user_token(cfg, request)
    path = f"/repos/{repo.owner}/{repo.name}"
    meta = api(user, path)
    if not meta.get("permissions", {}).get("pull"):
        raise HTTPException(403, "Repository read access required.")
    if pr:
        pull = api(user, f"{path}/pulls/{pr}")
        if (
            pull["state"] != "open"
            or (pull["head"]["repo"] or {}).get("id") != meta["id"]
        ):
            raise HTTPException(400, "Select an open, same-repository PR.")
        sha = pull["head"]["sha"]
    else:
        sha = api(
            user, path + "/commits/" + quote(branch or meta["default_branch"], safe="")
        )["sha"]
    if not re.fullmatch("[0-9a-f]{40}", sha):
        raise HTTPException(502, "Invalid commit response.")
    now = int(time.time())
    try:
        signed = jwt.encode(
            {"iat": now - 60, "exp": now + 480, "iss": cfg.github_app_id},
            Path(cfg.github_app_key_file).read_bytes(),
            algorithm="RS256",
        )
    except (OSError, ValueError, jwt.PyJWTError):
        raise HTTPException(
            503, "Check GitHub App signing key configuration."
        ) from None
    installation = api(signed, path + "/installation")["id"]
    grant = api(
        signed,
        f"/app/installations/{installation}/access_tokens",
        {"repository_ids": [meta["id"]], "permissions": {"contents": "read"}},
    )
    return sha, meta["id"], grant["token"]


def comment(cfg, request, finding):
    scan = finding.scan
    options = scan.job_options or {}
    pr = options.get("pr")
    if not pr or finding.is_secret or scan.status != "completed":
        raise HTTPException(
            400, "Only non-secret findings from a completed PR scan can be posted."
        )
    token = user_token(cfg, request)
    path = f"/repos/{scan.repository.owner}/{scan.repository.name}/pulls/{pr}"
    pull = api(token, path)
    if (
        pull["state"] != "open"
        or pull["head"]["sha"] != scan.commit_sha
        or pull["base"]["repo"]["id"] != options["github_id"]
    ):
        raise HTTPException(409, "PR changed or closed. Scan it again.")
    rule = re.sub(r"[^a-zA-Z0-9_.:/-]", "_", finding.rule_id)[:120]
    result = api(
        token,
        path + "/comments",
        {
            "commit_id": scan.commit_sha,
            "path": finding.file_path,
            "line": finding.start_line,
            "side": "RIGHT",
            "body": f"RepoCooked · {finding.severity} · `{rule}`\n\nPlease verify this finding on the changed line before merging.",
        },
    )
    return {"url": result["html_url"]}
