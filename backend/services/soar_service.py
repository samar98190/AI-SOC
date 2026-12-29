"""Automated SOAR containment, IP blocklist, device quarantine, and audit logging service."""

from __future__ import annotations

import ipaddress
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from backend.auth.authorization import enforce_tenant_access
from backend.database.models import BlockedIP, Device, Incident, SoarActionLog, User
from backend.services.notification_service import create_notification


def _log_action(
    db: Session,
    *,
    organization_id: int | None,
    action_type: str,
    target: str,
    actor_email: str,
    details: dict[str, Any] | None = None,
) -> SoarActionLog:
    entry = SoarActionLog(
        organization_id=organization_id,
        action_type=action_type,
        target=target[:195],
        status="EXECUTED",
        actor_email=actor_email[:175],
        details=details or {},
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry


def get_soar_overview(db: Session, organization_id: int | None) -> dict[str, Any]:
    """Return blocked IPs, quarantined devices, and recent SOAR response actions."""
    block_q = db.query(BlockedIP)
    log_q = db.query(SoarActionLog)
    dev_q = db.query(Device)
    if organization_id is not None:
        block_q = block_q.filter(BlockedIP.organization_id == organization_id)
        log_q = log_q.filter(SoarActionLog.organization_id == organization_id)
        dev_q = dev_q.filter(Device.organization_id == organization_id)

    blocks = block_q.order_by(BlockedIP.created_at.desc()).limit(50).all()
    logs = log_q.order_by(SoarActionLog.created_at.desc()).limit(50).all()
    devices = dev_q.all()
    quarantined = [d for d in devices if d.status == "quarantined"]

    return {
        "active_ip_blocks": sum(1 for b in blocks if b.is_active),
        "quarantined_devices": len(quarantined),
        "total_actions": len(logs),
        "blocked_ips": [
            {
                "id": b.id,
                "ip_address": b.ip_address,
                "reason": b.reason,
                "severity": b.severity,
                "blocked_by": b.blocked_by,
                "is_active": b.is_active,
                "created_at": b.created_at.isoformat() if b.created_at else "",
            }
            for b in blocks
        ],
        "actions": [
            {
                "id": a.id,
                "action_type": a.action_type,
                "target": a.target,
                "status": a.status,
                "actor_email": a.actor_email,
                "details": a.details or {},
                "created_at": a.created_at.isoformat() if a.created_at else "",
            }
            for a in logs
        ],
    }


def block_ip_address(
    db: Session,
    *,
    ip_raw: str,
    reason: str,
    severity: str,
    actor: User,
    organization_id: int | None,
) -> BlockedIP:
    """Validate and block an IP address for the target organization."""
    try:
        clean_ip = str(ipaddress.ip_address(ip_raw.strip()))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid IP address") from exc

    existing = (
        db.query(BlockedIP)
        .filter(
            BlockedIP.organization_id == organization_id,
            BlockedIP.ip_address == clean_ip,
            BlockedIP.is_active == True,  # noqa: E712
        )
        .first()
    )
    if existing is not None:
        return existing

    block = BlockedIP(
        organization_id=organization_id,
        ip_address=clean_ip,
        reason=reason.strip()[:235] or "Automated SOAR block",
        severity=severity.upper(),
        blocked_by=actor.email,
        is_active=True,
    )
    db.add(block)
    db.commit()
    db.refresh(block)

    _log_action(
        db,
        organization_id=organization_id,
        action_type="BLOCK_IP",
        target=clean_ip,
        actor_email=actor.email,
        details={"reason": block.reason, "severity": block.severity},
    )
    create_notification(
        db,
        title=f"SOAR Action: Blocked IP {clean_ip}",
        message=f"Firewall block applied by {actor.email} ({block.reason}).",
        severity=block.severity,
        user_id=actor.id,
        organization_id=organization_id,
    )
    return block


def unblock_ip_address(db: Session, *, block_id: int, actor: User) -> BlockedIP:
    block = db.query(BlockedIP).filter(BlockedIP.id == block_id).first()
    if block is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Blocked IP entry not found")
    enforce_tenant_access(actor, block.organization_id)
    block.is_active = False
    db.commit()
    db.refresh(block)

    _log_action(
        db,
        organization_id=block.organization_id,
        action_type="UNBLOCK_IP",
        target=block.ip_address,
        actor_email=actor.email,
        details={"block_id": block.id},
    )
    return block


def set_device_quarantine(db: Session, *, device_id: int, quarantine: bool, actor: User) -> Device:
    device = db.query(Device).filter(Device.id == device_id).first()
    if device is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")
    enforce_tenant_access(actor, device.organization_id)

    device.status = "quarantined" if quarantine else "protected"
    db.commit()
    db.refresh(device)

    action_type = "QUARANTINE_DEVICE" if quarantine else "RESTORE_DEVICE"
    _log_action(
        db,
        organization_id=device.organization_id,
        action_type=action_type,
        target=f"{device.hostname} ({device.ip_address})",
        actor_email=actor.email,
        details={"device_id": device.id, "new_status": device.status},
    )
    if quarantine:
        create_notification(
            db,
            title=f"SOAR Action: Host Quarantined ({device.hostname})",
            message=f"{device.hostname} ({device.ip_address}) isolated by {actor.email}.",
            severity="HIGH",
            user_id=actor.id,
            organization_id=device.organization_id,
        )
    return device


def execute_incident_containment(db: Session, *, incident: Incident, actor: User) -> dict[str, Any]:
    """Run automated containment playbook on an incident: block IPs, isolate matching hosts, mark contained."""
    enforce_tenant_access(actor, incident.organization_id)

    blocked: list[str] = []
    for ip in incident.source_ips or []:
        try:
            res = block_ip_address(
                db,
                ip_raw=str(ip),
                reason=f"Auto-containment for {incident.incident_code}",
                severity=incident.severity,
                actor=actor,
                organization_id=incident.organization_id,
            )
            blocked.append(res.ip_address)
        except HTTPException:
            continue

    quarantined_hosts: list[str] = []
    alert_hosts = {str(a.hostname) for a in incident.alerts if a.hostname}
    if alert_hosts and incident.organization_id is not None:
        matching_devices = (
            db.query(Device)
            .filter(Device.organization_id == incident.organization_id, Device.hostname.in_(alert_hosts))
            .all()
        )
        for dev in matching_devices:
            if dev.status != "quarantined":
                set_device_quarantine(db, device_id=dev.id, quarantine=True, actor=actor)
                quarantined_hosts.append(dev.hostname)

    incident.status = "CONTAINED"
    db.commit()
    db.refresh(incident)

    _log_action(
        db,
        organization_id=incident.organization_id,
        action_type="CONTAIN_INCIDENT",
        target=incident.incident_code,
        actor_email=actor.email,
        details={"blocked_ips": blocked, "quarantined_hosts": quarantined_hosts},
    )

    return {
        "incident_code": incident.incident_code,
        "status": incident.status,
        "blocked_ips": blocked,
        "quarantined_hosts": quarantined_hosts,
    }
