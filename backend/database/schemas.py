"""Pydantic v2 request and response schemas for AI-SOC."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from backend.auth.security_middleware import validate_password_strength


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: "UserOut"


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=180)
    password: str = Field(min_length=1, max_length=128)


class RegisterRequest(BaseModel):
    email: str = Field(min_length=3, max_length=180)
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=8, max_length=128)
    role: str = "INDIVIDUAL_USER"
    organization_id: int | None = None

    @field_validator("password")
    @classmethod
    def check_password(cls, v: str) -> str:
        return validate_password_strength(v)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: str
    full_name: str
    role: str
    organization_id: int | None = None
    is_active: bool
    created_at: datetime


class UserCreate(BaseModel):
    email: str = Field(min_length=3, max_length=180)
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=8, max_length=128)
    role: Literal["SUPER_ADMIN", "ORGANIZATION_ADMIN", "SECURITY_ANALYST", "EMPLOYEE", "INDIVIDUAL_USER"] = "EMPLOYEE"
    organization_id: int | None = None

    @field_validator("password")
    @classmethod
    def check_password(cls, v: str) -> str:
        return validate_password_strength(v)


class OrganizationCreate(BaseModel):
    name: str
    slug: str
    plan_tier: str = "enterprise"
    security_policy: dict[str, Any] = Field(default_factory=dict)


class OrganizationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    slug: str
    plan_tier: str
    security_policy: dict[str, Any]
    created_at: datetime


class DeviceCreate(BaseModel):
    organization_id: int | None = None
    hostname: str
    ip_address: str
    os_type: str = "Linux"
    status: str = "protected"
    risk_score: int = 5


class DeviceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    organization_id: int
    hostname: str
    ip_address: str
    os_type: str
    status: str
    risk_score: int
    last_seen: datetime


class URLScanRequest(BaseModel):
    url: str = Field(min_length=4, max_length=2048)


class PhishingScanRequest(BaseModel):
    subject: str = Field(default="", max_length=500)
    body: str = Field(min_length=1, max_length=20000)
    sender: str = Field(default="", max_length=255)


class IngestEventRequest(BaseModel):
    source_type: str = "application"
    source_ip: str | None = None
    destination_ip: str | None = None
    destination_port: int | None = None
    username: str | None = None
    hostname: str | None = None
    event_type: str = "security_event"
    failed_attempts: int = 0
    distinct_ips_24h: int = 1
    bytes_transferred: int = 0
    command: str = ""
    message: str = ""
    timestamp: str | None = None
    organization_id: int | None = None


class AlertOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    organization_id: int | None
    user_id: int | None
    incident_id: int | None
    title: str
    source_type: str
    source_ip: str | None
    destination_ip: str | None
    username: str | None
    hostname: str | None
    event_type: str
    category: str
    severity: str
    risk_score: float
    risk_score_100: int
    confidence: float
    status: str
    message: str
    reasons: list[Any]
    mitre_attck: dict[str, Any]
    threat_intel: dict[str, Any]
    created_at: datetime


class AlertStatusUpdate(BaseModel):
    status: Literal["OPEN", "INVESTIGATING", "RESOLVED", "DISMISSED"]


class IncidentOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    organization_id: int | None
    incident_code: str
    title: str
    severity: str
    status: str
    risk_score_100: int
    assigned_to: str | None
    source_ips: list[Any]
    affected_users: list[Any]
    categories: list[Any]
    timeline: list[Any]
    investigation_summary: str
    markdown_report: str
    created_at: datetime


class IncidentStatusUpdate(BaseModel):
    status: Literal["OPEN", "INVESTIGATING", "CONTAINED", "RESOLVED"]
    assigned_to: str | None = Field(default=None, max_length=120)


class InvestigationRequest(BaseModel):
    incident_id: int
    question: str = Field(default="", max_length=1000)


class NotificationOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    user_id: int | None
    organization_id: int | None
    title: str
    message: str
    severity: str
    is_read: bool
    created_at: datetime
