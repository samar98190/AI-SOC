"""Zero-dependency HS256 JWT creation, strict header validation, and token revocation."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from typing import Any

_REVOKED_LOCK = threading.Lock()
_REVOKED_JTIS: dict[str, int] = {}


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode(data + padding)


def _jwt_secret() -> str:
    secret = os.getenv("JWT_SECRET", "ai-soc-local-dev-secret-key-2026")
    if os.getenv("APP_ENV", "development").lower() == "production" and (
        len(secret) < 32 or "local-dev" in secret or "change-this" in secret
    ):
        raise RuntimeError("Insecure JWT_SECRET configured for production environment")
    return secret


def revoke_token(jti: str, exp: int) -> None:
    """Add a JWT ID to the revocation store until its natural expiration."""
    if not jti:
        return
    now = int(time.time())
    with _REVOKED_LOCK:
        # Prune expired entries
        expired = [k for k, v in _REVOKED_JTIS.items() if v < now]
        for k in expired:
            _REVOKED_JTIS.pop(k, None)
        _REVOKED_JTIS[jti] = exp


def is_token_revoked(jti: str) -> bool:
    if not jti:
        return False
    now = int(time.time())
    with _REVOKED_LOCK:
        exp = _REVOKED_JTIS.get(jti)
        return exp is not None and exp >= now


def create_access_token(subject: str, extra_claims: dict[str, Any] | None = None, expires_minutes: int = 720) -> str:
    """Create an HMAC-SHA256 signed JWT token with unique jti."""
    header = {"alg": "HS256", "typ": "JWT"}
    now = int(time.time())
    payload: dict[str, Any] = {
        "sub": subject,
        "jti": secrets.token_hex(16),
        "iat": now,
        "exp": now + expires_minutes * 60,
    }
    if extra_claims:
        payload.update(extra_claims)

    signing_input = (
        f"{_b64url_encode(json.dumps(header, separators=(',', ':')).encode())}"
        f".{_b64url_encode(json.dumps(payload, separators=(',', ':')).encode())}"
    )
    sig = hmac.new(_jwt_secret().encode("utf-8"), signing_input.encode("utf-8"), hashlib.sha256).digest()
    return f"{signing_input}.{_b64url_encode(sig)}"


def decode_access_token(token: str) -> dict[str, Any]:
    """Strictly verify header alg, HMAC signature, expiration, and revocation."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("Invalid token format")

    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
    except Exception as exc:
        raise ValueError("Malformed token header") from exc

    if header.get("alg") != "HS256" or header.get("typ") != "JWT":
        raise ValueError("Unsupported JWT algorithm or type")

    signing_input = f"{parts[0]}.{parts[1]}"
    expected_sig = hmac.new(_jwt_secret().encode("utf-8"), signing_input.encode("utf-8"), hashlib.sha256).digest()
    actual_sig = _b64url_decode(parts[2])
    if not hmac.compare_digest(expected_sig, actual_sig):
        raise ValueError("Invalid token signature")

    payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    if int(payload.get("exp", 0)) < int(time.time()):
        raise ValueError("Token expired")
    if is_token_revoked(str(payload.get("jti", ""))):
        raise ValueError("Token has been revoked")
    return payload
