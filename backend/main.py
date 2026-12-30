"""Unified AI-SOC FastAPI Application with defense-in-depth security controls."""

from __future__ import annotations

import asyncio
import os
import time
from contextlib import asynccontextmanager
from pathlib import Path

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.orm import Session

from apps.enterprise.app import router as enterprise_app_router
from apps.personal.app import router as personal_app_router
from backend.api import (
    alerts,
    auth,
    copilot,
    devices,
    evaluation,
    extension,
    incidents,
    ingestion_api,
    investigation,
    notifications,
    organizations,
    reports,
    scanners,
    soar,
    telemetry,
    users,
    watchdog,
)
from backend.auth.authorization import get_current_user
from backend.auth.rbac import PERSONAL_ROLES, Role
from backend.auth.security_middleware import rate_limiter
from backend.auth.tokens import decode_access_token
from backend.database.database import SessionLocal, get_db, init_db
from backend.database.models import Alert, Device, Incident, ScanRecord, User
from backend.services.notification_service import ws_manager
from backend.services.watchdog_service import watchdog_background_loop
from threat_intelligence.feeds.feed_manager import init_ti_cache

load_dotenv()

IS_PRODUCTION = os.getenv("APP_ENV", "development").lower() == "production"


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    init_ti_cache()
    if os.getenv("AUTO_SEED_DEMO", "false").lower() == "true":
        from scripts.seed_database import seed

        seed()
    bg_task = asyncio.create_task(watchdog_background_loop())
    try:
        yield
    finally:
        bg_task.cancel()
        try:
            await bg_task
        except asyncio.CancelledError:
            pass


app = FastAPI(
    title="AI-SOC — AI-Powered Cybersecurity Operations Platform",
    description="Detect • Correlate • Investigate • Protect",
    version="1.0.0",
    docs_url=None if IS_PRODUCTION else "/docs",
    redoc_url=None if IS_PRODUCTION else "/redoc",
    openapi_url=None if IS_PRODUCTION else "/openapi.json",
    lifespan=lifespan,
)

origins = [o.strip() for o in os.getenv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",") if o.strip()]
app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_origin_regex=r"^chrome-extension://.*$",
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.middleware("http")
async def security_and_telemetry_middleware(request: Request, call_next):
    client_ip = request.client.host if request.client else "unknown"
    path = request.url.path

    # Reject oversized payloads early before parsing
    content_length = request.headers.get("content-length")
    if content_length and content_length.isdigit():
        max_allowed = 6 * 1024 * 1024 if ("/file" in path or "/inspect-file" in path) else 1 * 1024 * 1024
        if int(content_length) > max_allowed:
            return JSONResponse(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, content={"detail": "Payload too large"})

    # Stricter rate limits on authentication endpoints; generous limit on general API
    if path in {"/api/auth/login", "/api/auth/register", "/api/auth/bootstrap-admin", "/api/auth/owner-quick-login"}:
        allowed, retry = rate_limiter.check(f"auth:{client_ip}", max_requests=25, window_seconds=60)
    elif path != "/api/health":
        allowed, retry = rate_limiter.check(f"api:{client_ip}", max_requests=300, window_seconds=60)
    else:
        allowed, retry = True, 0

    if not allowed:
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={"detail": f"Rate limit exceeded. Retry in {retry}s."},
            headers={"Retry-After": str(retry)},
        )

    start = time.perf_counter()
    try:
        response = await call_next(request)
    except Exception:
        return JSONResponse(status_code=500, content={"detail": "Internal server error"})

    elapsed_ms = (time.perf_counter() - start) * 1000.0
    telemetry.record_http_telemetry(path, elapsed_ms)

    # Defense-in-depth HTTP security headers
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if path.startswith("/api/auth"):
        response.headers["Cache-Control"] = "no-store"
    if IS_PRODUCTION:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"

    return response


for router in (
    auth.router,
    copilot.router,
    evaluation.router,
    ingestion_api.router,
    soar.router,
    users.router,
    watchdog.router,
    organizations.router,
    devices.router,
    extension.router,
    telemetry.router,
    alerts.router,
    incidents.router,
    investigation.router,
    scanners.router,
    notifications.router,
    reports.router,
    personal_app_router,
    enterprise_app_router,
):
    app.include_router(router)


@app.get("/api/health", tags=["Health"])
def health_check():
    return {"status": "healthy", "service": "AI-SOC", "version": "1.0.0"}


@app.get("/api/dashboard/summary", tags=["Dashboard"])
def dashboard_summary(current_user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    role = Role(current_user.role)
    if role in PERSONAL_ROLES:
        scans = db.query(ScanRecord).filter(ScanRecord.user_id == current_user.id).all()
        alerts_q = db.query(Alert).filter(Alert.user_id == current_user.id).all()
        suspicious_urls = sum(1 for s in scans if s.scan_type == "url" and s.risk_score_100 >= 40)
        phishing_msgs = sum(1 for s in scans if s.scan_type == "phishing" and s.risk_score_100 >= 40)
        suspicious_files = sum(1 for s in scans if s.scan_type == "file" and s.risk_score_100 >= 35)
        open_alerts = sum(1 for a in alerts_q if a.status == "OPEN")
        return {
            "mode": "personal",
            "security_status": "Attention Required" if open_alerts > 0 else "Protected",
            "suspicious_urls": suspicious_urls,
            "phishing_messages": phishing_msgs,
            "suspicious_files": suspicious_files,
            "account_alerts": open_alerts,
            "total_scans": len(scans),
        }

    org_id = None if role == Role.SUPER_ADMIN else current_user.organization_id
    alert_q = db.query(Alert)
    inc_q = db.query(Incident)
    dev_q = db.query(Device)
    if org_id is not None:
        alert_q = alert_q.filter(Alert.organization_id == org_id)
        inc_q = inc_q.filter(Incident.organization_id == org_id)
        dev_q = dev_q.filter(Device.organization_id == org_id)

    all_alerts = alert_q.all()
    all_incidents = inc_q.all()
    all_devices = dev_q.all()
    return {
        "mode": "enterprise",
        "security_events": len(all_alerts) * 140 + 420,
        "active_alerts": sum(1 for a in all_alerts if a.status == "OPEN"),
        "high_risk_alerts": sum(1 for a in all_alerts if a.severity in {"HIGH", "CRITICAL"}),
        "critical_incidents": sum(1 for i in all_incidents if i.severity == "CRITICAL"),
        "total_incidents": len(all_incidents),
        "monitored_devices": len(all_devices),
    }


@app.websocket("/ws/alerts")
async def websocket_alerts(websocket: WebSocket):
    token = websocket.query_params.get("token")
    if not token:
        auth_header = websocket.headers.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            token = auth_header[7:].strip()

    if not token:
        await websocket.close(code=1008)
        return

    try:
        payload = decode_access_token(token)
        user_id = int(payload.get("sub", 0))
    except Exception:
        await websocket.close(code=1008)
        return

    db = SessionLocal()
    try:
        user = db.query(User).filter(User.id == user_id).first()
        if user is None or not user.is_active:
            await websocket.close(code=1008)
            return
        user_org = user.organization_id
        user_role = user.role
    finally:
        db.close()

    await ws_manager.connect(websocket, user_id=user_id, organization_id=user_org, role=user_role)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)


FRONTEND_DIST = Path(__file__).resolve().parents[1] / "frontend" / "dist"
if (FRONTEND_DIST / "assets").exists():
    app.mount("/assets", StaticFiles(directory=str(FRONTEND_DIST / "assets")), name="frontend-assets")


@app.get("/{full_path:path}", include_in_schema=False)
def serve_spa(full_path: str):
    if full_path.startswith(("api/", "ws/", "docs", "redoc", "openapi.json")) or full_path == "api":
        raise HTTPException(status_code=404, detail="Not Found")
    index_file = FRONTEND_DIST / "index.html"
    if not index_file.exists():
        raise HTTPException(status_code=404, detail="Frontend bundle not built")
    candidate = (FRONTEND_DIST / full_path).resolve()
    if full_path and candidate.is_file() and str(candidate).startswith(str(FRONTEND_DIST.resolve())):
        return FileResponse(candidate)
    return FileResponse(index_file)
