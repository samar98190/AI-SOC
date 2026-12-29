"""SOAR automated containment, IP blocklist, device quarantine, and IOC export API."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.auth.authorization import enforce_tenant_access, require_permission
from backend.auth.rbac import Role
from backend.database.database import get_db
from backend.database.models import User
from backend.database.repositories.incident_repo import IncidentRepository
from backend.services.soar_service import (
    block_ip_address,
    execute_incident_containment,
    get_soar_overview,
    set_device_quarantine,
    unblock_ip_address,
)

router = APIRouter(prefix="/api/soar", tags=["SOAR Automation"])


class BlockIPRequest(BaseModel):
    ip_address: str = Field(min_length=3, max_length=64)
    reason: str = Field(default="Manual SOC block", max_length=230)
    severity: str = Field(default="HIGH", max_length=20)
    organization_id: int | None = None


@router.get("/overview")
def soar_overview(
    organization_id: int | None = None,
    current_user: User = Depends(require_permission("alerts:read")),
    db: Session = Depends(get_db),
):
    org_scope = enforce_tenant_access(current_user, organization_id)
    return get_soar_overview(db=db, organization_id=org_scope)


@router.post("/block-ip", status_code=status.HTTP_201_CREATED)
def block_ip(
    payload: BlockIPRequest,
    current_user: User = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
):
    org_id = payload.organization_id if current_user.role == Role.SUPER_ADMIN.value else current_user.organization_id
    blk = block_ip_address(
        db,
        ip_raw=payload.ip_address,
        reason=payload.reason,
        severity=payload.severity,
        actor=current_user,
        organization_id=org_id,
    )
    return {
        "id": blk.id,
        "ip_address": blk.ip_address,
        "reason": blk.reason,
        "severity": blk.severity,
        "is_active": blk.is_active,
    }


@router.post("/unblock-ip/{block_id}")
def unblock_ip(
    block_id: int,
    current_user: User = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
):
    blk = unblock_ip_address(db, block_id=block_id, actor=current_user)
    return {"id": blk.id, "ip_address": blk.ip_address, "is_active": blk.is_active}


@router.post("/devices/{device_id}/quarantine")
def quarantine_device(
    device_id: int,
    current_user: User = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
):
    dev = set_device_quarantine(db, device_id=device_id, quarantine=True, actor=current_user)
    return {"id": dev.id, "hostname": dev.hostname, "status": dev.status}


@router.post("/devices/{device_id}/restore")
def restore_device(
    device_id: int,
    current_user: User = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
):
    dev = set_device_quarantine(db, device_id=device_id, quarantine=False, actor=current_user)
    return {"id": dev.id, "hostname": dev.hostname, "status": dev.status}


@router.post("/incidents/{incident_id}/contain")
def contain_incident(
    incident_id: int,
    current_user: User = Depends(require_permission("incidents:manage")),
    db: Session = Depends(get_db),
):
    inc = IncidentRepository(db).get_by_id(incident_id)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    return execute_incident_containment(db, incident=inc, actor=current_user)


@router.get("/incidents/{incident_id}/export")
def export_incident_bundle(
    incident_id: int,
    current_user: User = Depends(require_permission("incidents:read")),
    db: Session = Depends(get_db),
):
    inc = IncidentRepository(db).get_by_id(incident_id)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    enforce_tenant_access(current_user, inc.organization_id)
    return {
        "incident_code": inc.incident_code,
        "title": inc.title,
        "severity": inc.severity,
        "status": inc.status,
        "risk_score_100": inc.risk_score_100,
        "iocs": {
            "source_ips": inc.source_ips or [],
            "affected_users": inc.affected_users or [],
        },
        "categories": inc.categories or [],
        "timeline": inc.timeline or [],
        "investigation_summary": inc.investigation_summary,
        "markdown_report": inc.markdown_report,
    }
