"""Security controls: rate limiting, brute-force login lockout, filename/upload sanitization, and password policy."""

from __future__ import annotations

import re
import threading
import time
from collections import defaultdict, deque
from pathlib import Path

from fastapi import HTTPException, UploadFile, status


def validate_password_strength(password: str) -> str:
    """Enforce strong password complexity."""
    if len(password) < 8:
        raise ValueError("Password must be at least 8 characters long")
    if not any(c.isupper() for c in password):
        raise ValueError("Password must contain at least one uppercase letter")
    if not any(c.islower() for c in password):
        raise ValueError("Password must contain at least one lowercase letter")
    if not any(c.isdigit() for c in password):
        raise ValueError("Password must contain at least one digit")
    return password


def sanitize_filename(raw_name: str | None) -> str:
    """Strip directory traversal components and unsafe characters from uploaded filenames."""
    base = Path(raw_name or "uploaded_file.bin").name
    cleaned = re.sub(r"[^A-Za-z0-9._\-]", "_", base).lstrip(".")
    return (cleaned or "uploaded_file.bin")[:120]


async def read_upload_bounded(upload: UploadFile, max_bytes: int = 5 * 1024 * 1024) -> bytes:
    """Read an uploaded file in chunks and abort immediately if it exceeds max_bytes."""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await upload.read(65536)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"File exceeds {max_bytes // (1024 * 1024)}MB limit",
            )
        chunks.append(chunk)
    return b"".join(chunks)


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str, max_requests: int, window_seconds: int) -> tuple[bool, int]:
        now = time.time()
        cutoff = now - window_seconds
        with self._lock:
            q = self._buckets[key]
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= max_requests:
                retry_after = max(1, int(window_seconds - (now - q[0])))
                return False, retry_after
            q.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


class LoginAttemptGuard:
    """Prevent credential stuffing / brute-force attacks by locking out repeated failures."""

    def __init__(self, max_failures: int = 5, lockout_seconds: int = 300) -> None:
        self.max_failures = max_failures
        self.lockout_seconds = lockout_seconds
        self._lock = threading.Lock()
        self._failures: dict[str, deque[float]] = defaultdict(deque)
        self._locked_until: dict[str, float] = {}

    def _key(self, ip: str, email: str) -> str:
        return f"{ip}:{email.lower().strip()}"

    def assert_not_locked(self, ip: str, email: str) -> None:
        key = self._key(ip, email)
        now = time.time()
        with self._lock:
            until = self._locked_until.get(key, 0.0)
            if until > now:
                retry = max(1, int(until - now))
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail=f"Too many failed login attempts. Try again in {retry}s.",
                    headers={"Retry-After": str(retry)},
                )

    def record_failure(self, ip: str, email: str) -> None:
        key = self._key(ip, email)
        now = time.time()
        cutoff = now - self.lockout_seconds
        with self._lock:
            q = self._failures[key]
            while q and q[0] < cutoff:
                q.popleft()
            q.append(now)
            if len(q) >= self.max_failures:
                self._locked_until[key] = now + self.lockout_seconds

    def record_success(self, ip: str, email: str) -> None:
        key = self._key(ip, email)
        with self._lock:
            self._failures.pop(key, None)
            self._locked_until.pop(key, None)

    def reset(self) -> None:
        with self._lock:
            self._failures.clear()
            self._locked_until.clear()


rate_limiter = SlidingWindowRateLimiter()
login_guard = LoginAttemptGuard()
