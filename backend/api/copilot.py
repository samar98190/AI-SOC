"""AI SOC Copilot Chat API endpoints for Personal and Enterprise users."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from backend.auth.authorization import get_current_user
from backend.database.database import get_db
from backend.database.models import User
from backend.services.copilot_service import get_copilot_suggestions, run_copilot_chat

router = APIRouter(prefix="/api/copilot", tags=["AI SOC Copilot"])


class CopilotHistoryItem(BaseModel):
    role: str = Field(max_length=20)
    content: str = Field(max_length=1200)


class CopilotChatRequest(BaseModel):
    message: str = Field(min_length=1, max_length=2000)
    incident_id: int | None = None
    history: list[CopilotHistoryItem] = Field(default_factory=list, max_length=10)


@router.get("/suggestions")
def copilot_suggestions(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return get_copilot_suggestions(db=db, user=current_user)


@router.post("/chat")
def copilot_chat(
    payload: CopilotChatRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return run_copilot_chat(
        db=db,
        user=current_user,
        message=payload.message,
        incident_id=payload.incident_id,
        history=[h.model_dump() for h in payload.history],
    )
