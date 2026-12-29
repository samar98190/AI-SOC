"""AI model evaluation benchmarks (Exp-1 to Exp-4) and Explainable AI (XAI) API."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from backend.auth.authorization import require_permission
from backend.database.models import User
from backend.services.evaluation_service import compute_research_metrics, explain_url_xai

router = APIRouter(prefix="/api/evaluation", tags=["AI Evaluation & XAI"])


class ExplainURLRequest(BaseModel):
    url: str = Field(min_length=4, max_length=600)


@router.get("/metrics")
def get_evaluation_metrics(
    refresh: bool = False,
    _: User = Depends(require_permission("incidents:read")),
):
    return compute_research_metrics(force_refresh=refresh)


@router.post("/explain-url")
def explain_url(
    payload: ExplainURLRequest,
    _: User = Depends(require_permission("scanners:run")),
):
    return explain_url_xai(payload.url)
