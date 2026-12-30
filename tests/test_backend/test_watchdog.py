"""Tests for continuous background watchdog monitoring, heartbeat ingestion, and instant warnings."""

from __future__ import annotations


def _login(client, email: str, password: str = "Pass1234!") -> dict[str, str]:
    resp = client.post("/api/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_watchdog_config_status_and_heartbeat_warnings(client, seeded_users):
    headers = _login(client, "user@personal.local")

    # 1. Default status & live config toggle
    st = client.get("/api/watchdog/status", headers=headers)
    assert st.status_code == 200
    assert st.json()["enabled"] is True

    cfg = client.post("/api/watchdog/config", headers=headers, json={"enabled": True, "interval_seconds": 10})
    assert cfg.status_code == 200
    assert cfg.json()["interval_seconds"] == 10

    # 2. Heartbeat telemetry with suspicious process, malicious TI IP, port 4444, and malicious file
    hb = client.post(
        "/api/watchdog/heartbeat",
        headers=headers,
        json={
            "hostname": "samar-laptop",
            "processes": [
                {"name": "chrome.exe", "pid": "1012"},
                {"name": "mimikatz.exe", "pid": "8844", "cmdline": "mimikatz privilege::debug"},
            ],
            "connections": [
                {"local_ip": "192.168.1.5", "local_port": 51200, "remote_ip": "185.220.101.45", "remote_port": 4444},
            ],
            "files": [
                {"filename": "dropper.ps1", "classification": "MALICIOUS", "risk_score_100": 88, "reasons": ["PowerShell dropper"]},
            ],
        },
    )
    assert hb.status_code == 200
    data = hb.json()
    warnings = data["sweep_result"]["new_warnings"]
    kinds = {w["kind"] for w in warnings}
    assert {"PROCESS", "NETWORK_IP", "PORT", "FILE"}.issubset(kinds)

    # 3. Verify simulated threat warning works and creates alerts
    sim = client.post("/api/watchdog/simulate-threat", headers=headers)
    assert sim.status_code == 200
    assert len(sim.json()["sweep_result"]["new_warnings"]) >= 2

    alerts = client.get("/api/alerts/", headers=headers)
    assert alerts.status_code == 200
    assert len(alerts.json()) >= 4
