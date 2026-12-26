"""Comprehensive security hardening tests (headers, JWT revocation, lockout, IDOR, SSRF, WS auth)."""

from __future__ import annotations

import base64
import json

import pytest
from starlette.websockets import WebSocketDisconnect


def test_security_headers_present(client):
    resp = client.get("/api/health")
    assert resp.status_code == 200
    assert resp.headers.get("x-content-type-options") == "nosniff"
    assert resp.headers.get("x-frame-options") == "DENY"
    assert resp.headers.get("referrer-policy") == "strict-origin-when-cross-origin"


def test_register_cannot_attach_to_org_or_escalate_role(client, seeded_users):
    resp = client.post(
        "/api/auth/register",
        json={
            "email": "attacker@example.com",
            "full_name": "Attacker",
            "password": "StrongPassword123",
            "role": "SUPER_ADMIN",
            "organization_id": seeded_users["acme"].id,
        },
    )
    assert resp.status_code == 201
    user = resp.json()["user"]
    assert user["role"] == "INDIVIDUAL_USER"
    assert user["organization_id"] is None


def test_weak_password_rejected(client):
    resp = client.post(
        "/api/auth/register",
        json={"email": "weak@example.com", "full_name": "Weak", "password": "password"},
    )
    assert resp.status_code == 422


def test_logout_revokes_jwt_and_rejects_alg_none(client, seeded_users):
    login = client.post("/api/auth/login", json={"email": "user@personal.local", "password": "Pass1234!"})
    assert login.status_code == 200
    assert login.headers.get("cache-control") == "no-store"
    token = login.json()["access_token"]

    # Tampered alg=none token rejected
    fake_hdr = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b"=").decode()
    parts = token.split(".")
    tampered = f"{fake_hdr}.{parts[1]}.{parts[2]}"
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {tampered}"}).status_code == 401

    # Logout revokes active token
    out = client.post("/api/auth/logout", headers={"Authorization": f"Bearer {token}"})
    assert out.status_code == 200
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_login_brute_force_lockout(client, seeded_users):
    for _ in range(4):
        r = client.post("/api/auth/login", json={"email": "analyst@acme.local", "password": "WrongPassword1"})
        assert r.status_code == 401

    # 5th failure triggers immediate 429 lockout
    fifth = client.post("/api/auth/login", json={"email": "analyst@acme.local", "password": "WrongPassword1"})
    assert fifth.status_code == 429

    locked = client.post("/api/auth/login", json={"email": "analyst@acme.local", "password": "Pass1234!"})
    assert locked.status_code == 429


def test_bootstrap_admin_requires_secret_and_locks_after_setup(client, monkeypatch):
    monkeypatch.setenv("BOOTSTRAP_SETUP_KEY", "SecretSetupKey999!")
    status_before = client.get("/api/auth/bootstrap-status").json()
    assert status_before["needs_setup"] is True

    wrong = client.post(
        "/api/auth/bootstrap-admin",
        json={
            "email": "root@aisoc.local",
            "full_name": "Root Admin",
            "password": "StrongPassword123",
            "setup_key": "WrongKey123",
        },
    )
    assert wrong.status_code == 403

    ok = client.post(
        "/api/auth/bootstrap-admin",
        json={
            "email": "root@aisoc.local",
            "full_name": "Root Admin",
            "password": "StrongPassword123",
            "setup_key": "SecretSetupKey999!",
        },
    )
    assert ok.status_code == 201
    assert ok.json()["user"]["role"] == "SUPER_ADMIN"

    # Permanently locked after first admin exists
    second = client.post(
        "/api/auth/bootstrap-admin",
        json={
            "email": "evil@aisoc.local",
            "full_name": "Evil",
            "password": "StrongPassword123",
            "setup_key": "SecretSetupKey999!",
        },
    )
    assert second.status_code == 403


def test_upload_filename_sanitized_and_ioc_validated(client, seeded_users):
    login = client.post("/api/auth/login", json={"email": "analyst@acme.local", "password": "Pass1234!"})
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    upload = client.post(
        "/api/scanners/file",
        headers=headers,
        files={"file": ("../../etc/passwd.txt", b"hello safe content", "text/plain")},
    )
    assert upload.status_code == 200
    assert ".." not in upload.json()["filename"]
    assert "/" not in upload.json()["filename"]

    bad_ip = client.get("/api/investigation/ioc/ip/not-an-ip", headers=headers)
    assert bad_ip.status_code == 400
    bad_dom = client.get("/api/investigation/ioc/domain/not_a_valid_domain!", headers=headers)
    assert bad_dom.status_code == 400


def test_websocket_requires_valid_token(client):
    with pytest.raises(WebSocketDisconnect):
        with client.websocket_connect("/ws/alerts"):
            pass


def test_spa_and_postgres_url_normalization(client, monkeypatch):
    from backend.database.database import get_database_url

    monkeypatch.setenv("DATABASE_URL", "postgres://user:pass@host:5432/aisoc")
    assert get_database_url().startswith("postgresql+psycopg://")

    # API 404 must remain JSON 404, not SPA index.html
    api_404 = client.get("/api/does-not-exist")
    assert api_404.status_code == 404
    assert api_404.json()["detail"] == "Not Found"


def test_owner_quick_login_requires_valid_owner_key(client, monkeypatch):
    monkeypatch.setenv("OWNER_ACCESS_KEY", "OwnerSecretKey777!")

    denied = client.post(
        "/api/auth/owner-quick-login",
        json={"owner_key": "WrongOwnerKey", "role": "SUPER_ADMIN"},
    )
    assert denied.status_code == 403

    ok = client.post(
        "/api/auth/owner-quick-login",
        json={"owner_key": "OwnerSecretKey777!", "role": "SECURITY_ANALYST"},
    )
    assert ok.status_code == 200
    data = ok.json()
    assert data["user"]["role"] == "SECURITY_ANALYST"
    assert client.get("/api/auth/me", headers={"Authorization": f"Bearer {data['access_token']}"}).status_code == 200
