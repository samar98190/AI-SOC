"""AI + RAG Incident Investigation & Threat Intelligence lookup API."""

from __future__ import annotations

import ipaddress
import re

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from backend.auth.authorization import enforce_tenant_access, require_permission
from backend.database.database import get_db
from backend.database.models import User
from backend.database.repositories.incident_repo import IncidentRepository
from backend.database.schemas import InvestigationRequest
from backend.services.incident_service import run_incident_investigation
from rag.retrieval.context_builder import sanitize_untrusted_text
from threat_intelligence.ioc.domain_analyzer import analyze_domain
from threat_intelligence.ioc.ip_analyzer import analyze_ip

router = APIRouter(prefix="/api/investigation", tags=["AI Investigation"])

DOMAIN_VALID_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")


@router.post("/run")
def investigate(
    payload: InvestigationRequest,
    current_user: User = Depends(require_permission("investigation:run")),
    db: Session = Depends(get_db),
):
    inc = IncidentRepository(db).get_by_id(payload.incident_id)
    if inc is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Incident not found")
    enforce_tenant_access(current_user, inc.organization_id)
    safe_question = sanitize_untrusted_text(payload.question)
    return run_incident_investigation(db=db, incident=inc, question=safe_question)


@router.get("/ioc/ip/{ip}")
def lookup_ip_ioc(ip: str, _: User = Depends(require_permission("investigation:run"))):
    try:
        ipaddress.ip_address(ip.strip())
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid IP address") from exc
    return analyze_ip(ip.strip())


@router.get("/ioc/domain/{domain}")
def lookup_domain_ioc(domain: str, _: User = Depends(require_permission("investigation:run"))):
    cleaned = domain.strip().lower()
    if not DOMAIN_VALID_RE.match(cleaned):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid domain format")
    return analyze_domain(cleaned)
