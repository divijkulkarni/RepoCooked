"""Same-origin GitHub OAuth and production request controls."""

import base64
import contextvars
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import time
from collections import OrderedDict, deque
from threading import Lock
from urllib.parse import urlencode, urlsplit

import httpx
from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import delete, select, text
from starlette.concurrency import run_in_threadpool

from app.core.config import get_settings
from app.core.database import SessionLocal
from app.models.entities import AuthRecord

_identity = contextvars.ContextVar("account", default="local")


def account():
    return _identity.get()


def quota_lock(db):
    db.execute(text("SELECT pg_advisory_xact_lock(782419)"))


def sign(value, ttl):
    data = (
        base64.urlsafe_b64encode(json.dumps([value, int(time.time()) + ttl]).encode())
        .decode()
        .rstrip("=")
    )
    return (
        data
        + "."
        + hmac.new(
            get_settings().session_secret.encode(), data.encode(), hashlib.sha256
        ).hexdigest()
    )


def verify(token):
    try:
        data, mac = token.split(".")
        expected = hmac.new(
            get_settings().session_secret.encode(), data.encode(), hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(mac, expected):
            return None
        value, expiry = json.loads(
            base64.urlsafe_b64decode(data + "=" * (-len(data) % 4))
        )
        return value if expiry > time.time() else None
    except (ValueError, TypeError, AttributeError):
        return None


def _digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def issue(subject, ttl):
    token = sign(secrets.token_urlsafe(32), ttl)
    now = int(time.time())
    with SessionLocal.begin() as db:
        db.execute(delete(AuthRecord).where(AuthRecord.expires_at <= now))
        db.add(AuthRecord(digest=_digest(token), subject=subject, expires_at=now + ttl))
    return token


def resolve(token, *, consume=False, state=False):
    if not verify(token):
        return None
    filters = (
        AuthRecord.digest == _digest(token),
        AuthRecord.expires_at > int(time.time()),
        AuthRecord.subject == "oauth"
        if state
        else AuthRecord.subject.startswith("github:"),
    )
    with SessionLocal.begin() as db:
        if consume:
            # A single transaction can claim a given state, even across API processes.
            return db.scalar(
                delete(AuthRecord).where(*filters).returning(AuthRecord.subject)
            )
        return db.scalar(select(AuthRecord.subject).where(*filters))


def valid_origin(value: str) -> bool:
    # A callback must be derived from an origin, never a URL with userinfo,
    # a path, query, fragment or browser-specific slash normalization.
    if not value.isascii() or any(ord(c) <= 32 or ord(c) == 127 for c in value):
        return False
    try:
        parts = urlsplit(value)
        if not parts.hostname or parts.scheme != "https" or parts.port == 0:
            return False
        host = parts.hostname
        if ":" in host:
            host = f"[{ipaddress.IPv6Address(host)}]"
        elif any(
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            or not label.replace("-", "").isalnum()
            for label in host.split(".")
        ):
            return False
        return value == "https://" + host + (f":{parts.port}" if parts.port else "")
    except ValueError:
        return False


def install(app):
    cfg = get_settings()
    if cfg.app_env != "production":
        return
    if (
        not valid_origin(cfg.public_origin)
        or len(cfg.session_secret) < 32
        or not cfg.github_client_id
        or not cfg.github_client_secret
        or cfg.allow_local_samples
        or cfg.github_token
        or cfg.database_dialect != "postgresql"
    ):
        raise RuntimeError(
            "Unsafe production configuration; HTTPS, OAuth, strong session secret, PostgreSQL, no shared GitHub token required."
        )
    buckets = OrderedDict()
    mutex = Lock()

    def limited(key, maximum):
        now = time.monotonic()
        with mutex:
            q = buckets.setdefault(key, deque())
            buckets.move_to_end(key)
            while q and q[0] <= now - 60:
                q.popleft()
            if len(q) >= maximum:
                return True
            q.append(now)
            while len(buckets) > 10000:
                buckets.popitem(last=False)
            return False

    @app.middleware("http")
    async def guard(request: Request, call_next):
        path = request.url.path
        if os.getenv("RC_CADDY") == "1":
            try:
                peer = ipaddress.ip_address(request.headers.get("X-RepoCooked-IP", ""))
                bucket = str(
                    ipaddress.ip_network(
                        (peer, 64 if peer.version == 6 else 32), strict=False
                    )
                )
            except ValueError:
                bucket = "unknown"
            if (path == "/api/auth/login" and limited(("login", bucket), 12)) or (
                request.method == "POST"
                and path in {"/api/scans", "/api/scans/zip"}
                and limited(("submit", bucket), 30)
            ):
                return JSONResponse(
                    {"detail": "Rate limit exceeded."},
                    429,
                    headers={"Retry-After": "60"},
                )
        # Bound database writes from anonymous login requests across this API process.
        if path == "/api/auth/login" and limited("oauth-start", 120):
            return JSONResponse(
                {"detail": "Sign-in busy."}, 429, headers={"Retry-After": "60"}
            )
        if path.startswith("/api/") and path not in {
            "/api/health",
            "/api/auth/me",
            "/api/auth/login",
            "/api/auth/callback",
        }:
            identity = await run_in_threadpool(
                resolve, request.cookies.get("rc_session")
            )
            if not isinstance(identity, str) or not identity.startswith("github:"):
                return JSONResponse({"detail": "Sign in with GitHub."}, 401)
            if limited(identity, 120):
                return JSONResponse(
                    {"detail": "Rate limit exceeded."},
                    429,
                    headers={"Retry-After": "60"},
                )
            if (
                request.method not in {"GET", "HEAD", "OPTIONS"}
                and request.headers.get("origin") != cfg.public_origin
            ):
                return JSONResponse({"detail": "Invalid request origin."}, 403)
            token = _identity.set(identity)
            try:
                return await call_next(request)
            finally:
                _identity.reset(token)
        return await call_next(request)

    @app.get("/api/auth/me")
    def me(request: Request):
        return {"authenticated": bool(resolve(request.cookies.get("rc_session")))}

    @app.get("/api/auth/login")
    def login():
        state = issue("oauth", 600)
        url = "https://github.com/login/oauth/authorize?" + urlencode(
            {
                "client_id": cfg.github_client_id,
                "redirect_uri": cfg.public_origin + "/api/auth/callback",
                "state": state,
                "scope": "",
            }
        )
        response = RedirectResponse(url)
        response.set_cookie(
            "rc_state", state, max_age=600, secure=True, httponly=True, samesite="lax"
        )
        return response

    @app.get("/api/auth/callback")
    async def callback(
        request: Request, code: str = "", state: str = "", error: str = ""
    ):
        if (
            not state
            or not state.isascii()
            or not secrets.compare_digest(
                request.cookies.get("rc_state", "").encode(), state.encode()
            )
            or not await run_in_threadpool(resolve, state, consume=True, state=True)
        ):
            raise HTTPException(400, "Invalid OAuth state.")
        if error or not code:
            denied = error == "access_denied"
            response = JSONResponse(
                {
                    "detail": "GitHub authorization declined."
                    if denied
                    else "Invalid GitHub authorization response."
                },
                status_code=403 if denied else 400,
            )
            response.delete_cookie(
                "rc_state", secure=True, httponly=True, samesite="lax"
            )
            return response
        try:
            async with httpx.AsyncClient(
                timeout=10, follow_redirects=False, trust_env=False
            ) as client:
                result = await client.post(
                    "https://github.com/login/oauth/access_token",
                    data={
                        "client_id": cfg.github_client_id,
                        "client_secret": cfg.github_client_secret,
                        "code": code,
                        "redirect_uri": cfg.public_origin + "/api/auth/callback",
                    },
                    headers={"Accept": "application/json"},
                )
                payload = result.json() if result.is_success else {}
                access = (
                    payload.get("access_token") if isinstance(payload, dict) else None
                )
                if (
                    not isinstance(access, str)
                    or not access
                    or not access.isascii()
                    or not access.isprintable()
                ):
                    raise HTTPException(401, "GitHub sign-in failed.")
                user = await client.get(
                    "https://api.github.com/user",
                    headers={
                        "Authorization": "Bearer " + access,
                        "Accept": "application/vnd.github+json",
                    },
                )
                profile = user.json() if user.is_success else {}
                uid = profile.get("id") if isinstance(profile, dict) else None
                if type(uid) is not int or uid <= 0:
                    raise HTTPException(401, "GitHub identity unavailable.")
        except (httpx.HTTPError, ValueError):
            raise HTTPException(
                502, "GitHub sign-in unavailable. Start a new sign-in."
            ) from None
        response = RedirectResponse("/dashboard", 303)
        response.delete_cookie("rc_state", secure=True, httponly=True, samesite="lax")
        session = await run_in_threadpool(issue, "github:" + str(uid), 28800)
        if cfg.github_app_id:
            from app.services.github_app import vault

            response.set_cookie(
                "rc_github",
                vault(cfg, session).encrypt(access.encode()).decode(),
                max_age=28800,
                secure=True,
                httponly=True,
                samesite="lax",
                path="/api",
            )
        response.set_cookie(
            "rc_session",
            session,
            max_age=28800,
            secure=True,
            httponly=True,
            samesite="lax",
        )
        return response

    @app.post("/api/auth/logout")
    def logout(request: Request):
        resolve(request.cookies.get("rc_session"), consume=True)
        response = JSONResponse({"ok": True})
        response.delete_cookie(
            "rc_github", path="/api", secure=True, httponly=True, samesite="lax"
        )
        response.delete_cookie("rc_session", secure=True, httponly=True, samesite="lax")
        return response
