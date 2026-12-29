"""Multi-source log ingestion and live attack simulator endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.auth.authorization import require_permission
from backend.auth.rbac import Role
from backend.database.database import get_db
from backend.database.models import User
from backend.services.ingestion_service import (
    SIMULATION_SCENARIOS,
    ingest_raw_batch,
    simulate_attack_scenario,
)

router = APIRouter(prefix="/api/ingestion", tags=["Log Ingestion & Simulator"])


class BatchIngestRequest(BaseModel):
    source_type: str = Field(default="linux_auth", max_length=40)
    raw_lines: list[str] = Field(min_length=1, max_length=50)
    correlate: bool = True
    organization_id: int | None = None


@router.get("/scenarios")
def list_simulation_scenarios(_: User = Depends(require_permission("alerts:read"))):
    return [
        {"id": key, "name": val["name"], "description": val["description"], "event_count": len(val["events"])}
        for key, val in SIMULATION_SCENARIOS.items()
    ]


@router.post("/parse-and-ingest")
def parse_and_ingest_logs(
    payload: BatchIngestRequest,
    current_user: User = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
):
    org_id = payload.organization_id if current_user.role == Role.SUPER_ADMIN.value else current_user.organization_id
    return ingest_raw_batch(
        db,
        source_type=payload.source_type,
        raw_lines=payload.raw_lines,
        correlate=payload.correlate,
        actor=current_user,
        organization_id=org_id,
    )


@router.post("/simulate/{scenario}")
def run_attack_simulation(
    scenario: str,
    organization_id: int | None = None,
    current_user: User = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
):
    org_id = organization_id if current_user.role == Role.SUPER_ADMIN.value else current_user.organization_id
    return simulate_attack_scenario(
        db,
        scenario=scenario,
        actor=current_user,
        organization_id=org_id,
    )
