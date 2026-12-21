"""Same-origin GitHub OAuth and production request controls."""
import base64
import os
import ipaddress
from sqlalchemy.exc import OperationalError
import contextvars
import hashlib
import hmac
import json
import secrets
import time
from collections import OrderedDict, deque
from threading import Lock
from urllib.parse import urlencode
import httpx
from fastapi import Request, HTTPException
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import text
from app.core.config import get_settings

_identity = contextvars.ContextVar('account', default='local')
def account():
    return _identity.get()

def quota_lock(db):
    # The count after the lock must see the previous submitter's commit.
    db.execute(text("SET TRANSACTION ISOLATION LEVEL READ COMMITTED"))
    db.execute(text("SET LOCAL lock_timeout = '3s'"))
    try:
        db.execute(text('SELECT pg_advisory_xact_lock(782419)'))
    except OperationalError as exc:
        db.rollback()
        if getattr(exc.orig, 'sqlstate', '') == '55P03':
            raise HTTPException(503, 'Queue busy. Retry shortly.', headers={'Retry-After':'3'}) from None
        raise


def client_bucket(request):
    peer = request.client.host if request.client else "unknown"
    if os.getenv("RC_CADDY") == "1":
        peer = request.headers.get("x-repocooked-ip", peer)
    try:
        addr = ipaddress.ip_address(peer)
        if addr.version == 6:
            return str(addr.ipv4_mapped or ipaddress.ip_network((addr, 64), strict=False))
        return str(addr)
    except ValueError:
        return "unknown"


def throttle():
    return JSONResponse({"detail": "Too many requests. Retry in one minute."}, 429,
                        headers={"Retry-After": "60", "Cache-Control": "no-store"})

def sign(value, ttl):
    data = base64.urlsafe_b64encode(json.dumps([value, int(time.time())+ttl]).encode()).decode()
    return data+'.'+hmac.new(get_settings().session_secret.encode(), data.encode(), hashlib.sha256).hexdigest()

def verify(token):
    try:
        data, mac = token.split('.')
        expected = hmac.new(get_settings().session_secret.encode(), data.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(mac, expected): return None
        value, expiry = json.loads(base64.urlsafe_b64decode(data))
        return value if expiry > time.time() else None
    except (ValueError, TypeError, AttributeError):
        return None

def install(app):
    cfg = get_settings()
    if cfg.app_env != 'production': return
    if (not cfg.public_origin.startswith('https://') or len(cfg.session_secret)<32 or not cfg.github_client_id or not cfg.github_client_secret or cfg.allow_local_samples or cfg.github_token or cfg.database_dialect != 'postgresql'):
        raise RuntimeError('Unsafe production configuration; HTTPS, OAuth, strong session secret, PostgreSQL, public repos only required.')
    buckets = OrderedDict()
    mutex = Lock()
    def limited(key, maximum):
        now = time.monotonic()
        with mutex:
            q = buckets.setdefault(key, deque())
            buckets.move_to_end(key)
            while q and q[0] <= now-60: q.popleft()
            if len(q) >= maximum: return True
            q.append(now)
            while len(buckets)>10000: buckets.popitem(last=False)
            return False
    @app.middleware('http')
    async def guard(request: Request, call_next):
        path = request.url.path
        if path.startswith('/api/'):
            key = client_bucket(request)
            if limited(('ip', key), 240):
                return throttle()
            if path in {'/api/auth/login', '/api/auth/callback'} and limited((path, key), 12):
                return throttle()
            if request.method == 'POST' and path in {'/api/repos', '/api/scans'} and limited(('write', key), 30):
                return throttle()
        if path.startswith('/api/') and path not in {'/api/health','/api/auth/me','/api/auth/login','/api/auth/callback'}:
            identity = verify(request.cookies.get('rc_session'))
            if not isinstance(identity,str) or not identity.startswith('github:'):
                return JSONResponse({'detail':'Sign in with GitHub.'},401)
            if limited(identity, 120):
                return throttle()
            if request.method not in {'GET','HEAD','OPTIONS'} and request.headers.get('origin') != cfg.public_origin:
                return JSONResponse({'detail':'Invalid request origin.'},403)
            token = _identity.set(identity)
            try: return await call_next(request)
            finally: _identity.reset(token)
        return await call_next(request)
    @app.get('/api/auth/me')
    def me(request: Request):
        return {'authenticated':bool(verify(request.cookies.get('rc_session')))}
    @app.get('/api/auth/login')
    def login():
        state = secrets.token_urlsafe(32)
        url = 'https://github.com/login/oauth/authorize?'+urlencode({'client_id':cfg.github_client_id,'redirect_uri':cfg.public_origin+'/api/auth/callback','state':state,'scope':''})
        response = RedirectResponse(url)
        response.set_cookie('rc_state',sign(state,600),max_age=600,secure=True,httponly=True,samesite='lax')
        return response
    @app.get('/api/auth/callback')
    async def callback(request: Request, code: str, state: str):
        if not state.isascii() or not secrets.compare_digest(verify(request.cookies.get('rc_state')) or '',state) or not state:
            raise HTTPException(400,'Invalid OAuth state.')
        async with httpx.AsyncClient(timeout=10,follow_redirects=False) as client:
            result = await client.post('https://github.com/login/oauth/access_token',data={'client_id':cfg.github_client_id,'client_secret':cfg.github_client_secret,'code':code,'redirect_uri':cfg.public_origin+'/api/auth/callback'},headers={'Accept':'application/json'})
            access = result.json().get('access_token') if result.is_success else None
            if not access: raise HTTPException(401,'GitHub sign-in failed.')
            user = await client.get('https://api.github.com/user',headers={'Authorization':'Bearer '+access,'Accept':'application/vnd.github+json'})
            uid = user.json().get('id') if user.is_success else None
            if not isinstance(uid,int): raise HTTPException(401,'GitHub identity unavailable.')
        response = RedirectResponse('/dashboard',303)
        response.delete_cookie('rc_state',secure=True,httponly=True,samesite='lax')
        response.set_cookie('rc_session',sign('github:'+str(uid),28800),max_age=28800,secure=True,httponly=True,samesite='lax')
        return response
    @app.post('/api/auth/logout')
    def logout():
        response = JSONResponse({'ok':True})
        response.delete_cookie('rc_session',secure=True,httponly=True,samesite='lax')
        return response
