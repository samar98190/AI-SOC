"""Authentication API endpoints (login, register, logout, current user) with brute-force protection."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials
from sqlalchemy.orm import Session

from backend.auth.authorization import bearer_scheme, get_current_user
from backend.auth.rbac import Role
from backend.auth.security_middleware import login_guard
from backend.auth.tokens import decode_access_token, revoke_token
from backend.database.database import get_db
from backend.database.models import User
from backend.database.schemas import LoginRequest, RegisterRequest, TokenResponse, UserOut
from backend.services.user_service import authenticate_user, register_user

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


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
