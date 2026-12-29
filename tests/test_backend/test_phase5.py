"""Integration tests for Phase 5: SOAR containment, live ingestion/simulator, and AI evaluation."""

from __future__ import annotations

from backend.auth.rbac import Role
from backend.database.models import Device
from backend.services.user_service import register_user


def _login(client, email: str, password: str = "Pass1234!") -> dict[str, str]:
    resp = client.post("/api/auth/login", json={"email": email, "password": password})
    assert resp.status_code == 200
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def test_phase5_ingestion_simulation_and_soar_containment(client, test_db_session, seeded_users):
    acme = seeded_users["acme"]
    nova = seeded_users["nova"]
    register_user(test_db_session, "nova.ops@nova.local", "Nova Ops", "Pass1234!", Role.SECURITY_ANALYST.value, nova.id)
    dev = Device(organization_id=acme.id, hostname="prod-auth-01", ip_address="10.0.1.15", os_type="Ubuntu", status="at_risk", risk_score=80)
    test_db_session.add(dev)
    test_db_session.commit()
    test_db_session.refresh(dev)

    headers = _login(client, "analyst@acme.local")
    nova_headers = _login(client, "nova.ops@nova.local")

    # 1. List scenarios & run live SSH brute-force simulation
    sc = client.get("/api/ingestion/scenarios", headers=headers)
    assert sc.status_code == 200
    assert any(item["id"] == "ssh_brute_force" for item in sc.json())

    sim = client.post("/api/ingestion/simulate/ssh_brute_force", headers=headers)
    assert sim.status_code == 200
    sim_data = sim.json()
    assert sim_data["events_ingested"] == 4
    assert len(sim_data["correlated_incidents"]) >= 1
    inc_id = sim_data["correlated_incidents"][0]["id"]

    # 2. Parse raw Linux auth logs + cloud events
    batch = client.post(
        "/api/ingestion/parse-and-ingest",
        headers=headers,
        json={
            "source_type": "linux_auth",
            "raw_lines": ["Dec 28 22:10:01 prod-auth-01 sshd[12]: Failed password for root from 45.155.205.91 port 22 ssh2"],
            "correlate": False,
        },
    )
    assert batch.status_code == 200
    assert batch.json()["ingested_count"] == 1

    # 3. Execute 1-click incident containment + export IOC bundle
    contain = client.post(f"/api/soar/incidents/{inc_id}/contain", headers=headers)
    assert contain.status_code == 200
    cdata = contain.json()
    assert cdata["status"] == "CONTAINED"
    assert "185.220.101.45" in cdata["blocked_ips"]
    assert "prod-auth-01" in cdata["quarantined_hosts"]

    export = client.get(f"/api/soar/incidents/{inc_id}/export", headers=headers)
    assert export.status_code == 200
    assert "185.220.101.45" in export.json()["iocs"]["source_ips"]

    # 4. Manual block/unblock + invalid IP guard + device restore
    bad_ip = client.post("/api/soar/block-ip", headers=headers, json={"ip_address": "not-an-ip"})
    assert bad_ip.status_code == 400

    blk = client.post("/api/soar/block-ip", headers=headers, json={"ip_address": "91.132.147.22", "reason": "C2 probe"})
    assert blk.status_code == 201
    blk_id = blk.json()["id"]
    assert client.post(f"/api/soar/unblock-ip/{blk_id}", headers=headers).json()["is_active"] is False

    assert client.post(f"/api/soar/devices/{dev.id}/restore", headers=headers).json()["status"] == "protected"

    # 5. Cross-tenant isolation on SOAR
    assert client.post(f"/api/soar/incidents/{inc_id}/contain", headers=nova_headers).status_code == 403
    assert client.post(f"/api/soar/devices/{dev.id}/quarantine", headers=nova_headers).status_code == 403


def test_phase5_research_evaluation_and_xai(client, seeded_users):
    headers = _login(client, "analyst@acme.local")

    metrics = client.get("/api/evaluation/metrics", headers=headers)
    assert metrics.status_code == 200
    data = metrics.json()
    assert [e["id"] for e in data["experiments"]] == ["Exp-1", "Exp-2", "Exp-3", "Exp-4"]
    assert data["models"]["url_detector"]["f1_score"] >= 0.8
    assert data["correlation_eval"]["noise_reduction_pct"] > 0

    xai = client.post(
        "/api/evaluation/explain-url",
        headers=headers,
        json={"url": "http://secure-login-example.xyz/verify/account"},
    )
    assert xai.status_code == 200
    xdata = xai.json()
    assert xdata["risk_score_100"] >= 60
    assert len(xdata["feature_contributions"]) >= 5
