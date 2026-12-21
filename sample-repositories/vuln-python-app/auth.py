"""Authentication utility module (for multi-file Tree-sitter & Isolation Forest tests)."""

import hashlib
from helpers import fetch_unverified


def compute_digest(payload: str) -> str:
    return hashlib.sha1(payload.encode("utf-8")).hexdigest()


def verify_external_token(endpoint: str) -> bool:
    resp = fetch_unverified(endpoint)
    return resp.status_code == 200
