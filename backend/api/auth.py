"""Authentication API endpoints (login, register, logout, bootstrap-admin, current user)."""

from __future__ import annotations

import hmac
import os
import secrets
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.orm import Session

from backend.auth.authorization import bearer_scheme, get_current_user
from backend.auth.rbac import Role
from backend.auth.security_middleware import login_guard, validate_password_strength
from backend.auth.tokens import create_access_token, decode_access_token, revoke_token
from backend.database.database import get_db
from backend.database.models import Alert, Organization, User
from backend.database.schemas import LoginRequest, RegisterRequest, TokenResponse, UserOut
from backend.services.organization_service import create_organization
from backend.services.user_service import authenticate_user, register_user

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


class BootstrapAdminRequest(BaseModel):
    email: str = Field(min_length=3, max_length=180)
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=8, max_length=128)
    setup_key: str = Field(min_length=8, max_length=256)

    @field_validator("password")
    @classmethod
    def check_password(cls, v: str) -> str:
        return validate_password_strength(v)


class OwnerQuickLoginRequest(BaseModel):
    owner_key: str = Field(min_length=8, max_length=256)
    role: Literal["SUPER_ADMIN", "ORGANIZATION_ADMIN", "SECURITY_ANALYST", "EMPLOYEE", "INDIVIDUAL_USER"]


@router.post("/owner-quick-login", response_model=TokenResponse)
def owner_quick_login(payload: OwnerQuickLoginRequest, request: Request, db: Session = Depends(get_db)):
    """Allow ONLY the server owner (holding OWNER_ACCESS_KEY) to switch/login by role in 1 click."""
    client_ip = request.client.host if request.client else "unknown"
    login_guard.assert_not_locked(client_ip, "owner-quick-login")

    expected_key = os.getenv("OWNER_ACCESS_KEY", "").strip()
    if not expected_key or not hmac.compare_digest(payload.owner_key.strip(), expected_key):
        login_guard.record_failure(client_ip, "owner-quick-login")
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid owner access key")

    login_guard.record_success(client_ip, "owner-quick-login")

    user = db.query(User).filter(User.role == payload.role, User.is_active == True).first()  # noqa: E712
    if user is None:
        org_id = None
        if payload.role in {Role.ORGANIZATION_ADMIN.value, Role.SECURITY_ANALYST.value, Role.EMPLOYEE.value}:
            org = db.query(Organization).first()
            if org is None:
                org = create_organization(db, name="Acme Global Corp", slug="acme-corp")
            org_id = org.id
        random_pw = f"Owner!{secrets.token_hex(16)}A1"
        user = register_user(
            db=db,
            email=f"owner.{payload.role.lower()}@aisoc.local",
            full_name=f"Owner ({payload.role.replace('_', ' ').title()})",
            password=random_pw,
            role=payload.role,
            organization_id=org_id,
        )

    token = create_access_token(
        subject=str(user.id),
        extra_claims={"role": user.role, "org_id": user.organization_id, "email": user.email},
    )
    return TokenResponse(access_token=token, user=UserOut.model_validate(user))


@router.get("/bootstrap-status")
def bootstrap_status(db: Session = Depends(get_db)):
    has_admin = db.query(User).filter(User.role == Role.SUPER_ADMIN.value).count() > 0
    return {"needs_setup": not has_admin}


@router.post("/bootstrap-admin", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
def bootstrap_admin(payload: BootstrapAdminRequest, db: Session = Depends(get_db)):
    if db.query(User).filter(User.role == Role.SUPER_ADMIN.value).count() > 0:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Initial admin already configured")

    expected_key = os.getenv("BOOTSTRAP_SETUP_KEY", "").strip()
    if not expected_key or not hmac.compare_digest(payload.setup_key.strip(), expected_key):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid bootstrap setup key")

    user = register_user(
        db=db,
        email=payload.email,
        full_name=payload.full_name,
        password=payload.password,
        role=Role.SUPER_ADMIN.value,
        organization_id=None,
    )
    auth = authenticate_user(db, payload.email, payload.password)
    assert auth is not None
    _, token = auth
    return TokenResponse(access_token=token, user=UserOut.model_validate(user))


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, db: Session = Depends(get_db)):
    # Public self-registration is strictly scoped to INDIVIDUAL_USER with no tenant attachment
    try:
        user = register_user(
            db=db,
            email=payload.email,
            full_name=payload.full_name,
            password=payload.password,
            role=Role.INDIVIDUAL_USER.value,
            organization_id=None,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    auth = authenticate_user(db, payload.email, payload.password)
    assert auth is not None
    _, token = auth
    return TokenResponse(access_token=token, user=UserOut.model_validate(user))


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    client_ip = request.client.host if request.client else "unknown"
    login_guard.assert_not_locked(client_ip, payload.email)

    auth = authenticate_user(db, payload.email, payload.password)
    if auth is None:
        login_guard.record_failure(client_ip, payload.email)
        try:
            login_guard.assert_not_locked(client_ip, payload.email)
        except HTTPException as lockout_exc:
            # Record a Brute Force security alert when lockout triggers
            db.add(
                Alert(
                    title=f"Login Brute Force Lockout: {payload.email[:80]}",
                    source_type="web_auth",
                    source_ip=client_ip,
                    username=payload.email[:120],
                    event_type="failed_login",
                    category="Brute Force",
                    severity="HIGH",
                    risk_score=0.82,
                    risk_score_100=82,
                    confidence=0.95,
                    status="OPEN",
                    message=f"5+ failed authentication attempts from {client_ip}",
                    reasons=["Triggered 5-attempt brute-force lockout"],
                    mitre_attck={"tactic": "Credential Access", "tactic_id": "TA0006", "technique_id": "T1110"},
                    threat_intel={},
                )
            )
            db.commit()
            raise lockout_exc
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid email or password")

    login_guard.record_success(client_ip, payload.email)
    user, token = auth
    return TokenResponse(access_token=token, user=UserOut.model_validate(user))


@router.post("/logout")
def logout(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    _: User = Depends(get_current_user),
):
    if credentials and credentials.credentials:
        payload = decode_access_token(credentials.credentials)
        revoke_token(str(payload.get("jti", "")), int(payload.get("exp", 0)))
    return {"status": "logged_out"}


@router.get("/me", response_model=UserOut)
def me(current_user: User = Depends(get_current_user)):
    return UserOut.model_validate(current_user)
