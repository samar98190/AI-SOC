"""Real-time backend telemetry collector and live metrics API."""

from __future__ import annotations

import threading
import time
from collections import deque
from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.auth.authorization import get_current_user
from backend.auth.rbac import PERSONAL_ROLES, Role
from backend.database.database import get_db
from backend.database.models import Alert, Device, Incident, ScanRecord, User

router = APIRouter(prefix="/api/telemetry", tags=["Telemetry"])

_LOCK = threading.Lock()
_HISTORY_MAX = 30
_REQUEST_TIMESTAMPS: deque[float] = deque(maxlen=500)
_LATENCIES_MS: deque[float] = deque(maxlen=200)
_ENGINE_STATS: dict[str, dict[str, Any]] = {
    "url": {"calls": 0, "last_ms": 0.0, "avg_ms": 0.0},
    "phishing": {"calls": 0, "last_ms": 0.0, "avg_ms": 0.0},
    "file": {"calls": 0, "last_ms": 0.0, "avg_ms": 0.0},
    "anomaly": {"calls": 0, "last_ms": 0.0, "avg_ms": 0.0},
    "correlation": {"calls": 0, "last_ms": 0.0, "avg_ms": 0.0},
    "investigation": {"calls": 0, "last_ms": 0.0, "avg_ms": 0.0},
}
_SERIES_BUFFER: deque[dict[str, Any]] = deque(maxlen=_HISTORY_MAX)


def record_http_telemetry(path: str, duration_ms: float) -> None:
    """Record real HTTP request timing and attribute engine-specific latency."""
    now = time.time()
    with _LOCK:
        _REQUEST_TIMESTAMPS.append(now)
        _LATENCIES_MS.append(duration_ms)

        engine_key = None
        if "/scanners/url" in path or "/extension/inspect-url" in path:
            engine_key = "url"
        elif "/scanners/phishing" in path or "/extension/inspect-gmail" in path:
            engine_key = "phishing"
        elif "/scanners/file" in path or "/extension/inspect-file" in path or "/extension/inspect-download" in path:
            engine_key = "file"
        elif "/alerts/ingest" in path:
            engine_key = "anomaly"
        elif "/incidents/correlate" in path:
            engine_key = "correlation"
        elif "/investigation/run" in path:
            engine_key = "investigation"

        if engine_key:
            stat = _ENGINE_STATS[engine_key]
            prev_calls = stat["calls"]
            stat["calls"] = prev_calls + 1
            stat["last_ms"] = round(duration_ms, 2)
            stat["avg_ms"] = round(((stat["avg_ms"] * prev_calls) + duration_ms) / (prev_calls + 1), 2)


@router.get("/live")
def get_live_telemetry(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    """Return real database counts, measured backend latencies, and rolling telemetry history."""
    now = time.time()
    role = Role(current_user.role)
    is_personal = role in PERSONAL_ROLES

    if is_personal:
        scans = db.query(ScanRecord).filter(ScanRecord.user_id == current_user.id).order_by(ScanRecord.id.desc()).all()
        alerts = db.query(Alert).filter(Alert.user_id == current_user.id).order_by(Alert.id.desc()).all()
        incidents = []
        devices = []
    else:
        org_id = None if role == Role.SUPER_ADMIN else current_user.organization_id
        aq = db.query(Alert)
        iq = db.query(Incident)
        dq = db.query(Device)
        sq = db.query(ScanRecord)
        if org_id is not None:
            aq = aq.filter(Alert.organization_id == org_id)
            iq = iq.filter(Incident.organization_id == org_id)
            dq = dq.filter(Device.organization_id == org_id)
            sq = sq.filter(ScanRecord.organization_id == org_id)
        alerts = aq.order_by(Alert.id.desc()).all()
        incidents = iq.order_by(Incident.id.desc()).all()
        devices = dq.all()
        scans = sq.order_by(ScanRecord.id.desc()).all()

    open_alerts = sum(1 for a in alerts if a.status == "OPEN")
    high_critical = sum(1 for a in alerts if a.severity in {"HIGH", "CRITICAL"})
    avg_alert_risk = round(sum(a.risk_score_100 for a in alerts[:20]) / max(1, len(alerts[:20])), 1) if alerts else 0.0
    avg_scan_risk = round(sum(s.risk_score_100 for s in scans[:20]) / max(1, len(scans[:20])), 1) if scans else 0.0

    with _LOCK:
        # Requests in the last 10 seconds
        recent_reqs = sum(1 for ts in _REQUEST_TIMESTAMPS if now - ts <= 10.0)
        avg_lat = round(sum(_LATENCIES_MS) / len(_LATENCIES_MS), 2) if _LATENCIES_MS else 0.0
        snapshot = {
            "ts": time.strftime("%H:%M:%S"),
            "requests_10s": recent_reqs,
            "avg_latency_ms": avg_lat,
            "open_alerts": open_alerts,
            "high_critical_alerts": high_critical,
            "avg_risk": round(max(avg_alert_risk, avg_scan_risk), 1),
            "total_scans": len(scans),
        }
        _SERIES_BUFFER.append(snapshot)
        series = list(_SERIES_BUFFER)
        engines = {k: dict(v) for k, v in _ENGINE_STATS.items()}

    return {
        "mode": "personal" if is_personal else "enterprise",
        "snapshot": snapshot,
        "counts": {
            "alerts_total": len(alerts),
            "open_alerts": open_alerts,
            "high_critical_alerts": high_critical,
            "incidents_total": len(incidents),
            "critical_incidents": sum(1 for i in incidents if i.severity == "CRITICAL"),
            "devices_total": len(devices),
            "at_risk_devices": sum(1 for d in devices if d.status == "at_risk"),
            "scans_total": len(scans),
            "url_risky": sum(1 for s in scans if s.scan_type == "url" and s.risk_score_100 >= 40),
            "phishing_risky": sum(1 for s in scans if s.scan_type == "phishing" and s.risk_score_100 >= 40),
            "file_risky": sum(1 for s in scans if s.scan_type == "file" and s.risk_score_100 >= 35),
        },
        "engines": engines,
        "series": series,
        "recent_alerts": [
            {
                "id": a.id,
                "title": a.title,
                "severity": a.severity,
                "category": a.category,
                "risk_score_100": a.risk_score_100,
                "source_ip": a.source_ip,
                "username": a.username,
                "status": a.status,
                "mitre_attck": a.mitre_attck,
                "created_at": a.created_at.isoformat() if a.created_at else "",
            }
            for a in alerts[:8]
        ],
        "recent_incidents": [
            {
                "id": i.id,
                "incident_code": i.incident_code,
                "title": i.title,
                "severity": i.severity,
                "risk_score_100": i.risk_score_100,
                "status": i.status,
                "source_ips": i.source_ips,
                "timeline": i.timeline,
            }
            for i in incidents[:5]
        ],
        "recent_scans": [
            {
                "id": s.id,
                "scan_type": s.scan_type,
                "target": s.target,
                "classification": s.classification,
                "risk_score_100": s.risk_score_100,
                "created_at": s.created_at.isoformat() if s.created_at else "",
            }
            for s in scans[:6]
        ],
    }
