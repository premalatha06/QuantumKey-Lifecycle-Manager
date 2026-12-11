from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_user
from app.auth.jwt import create_access_token, decode_access_token
from app.auth.passwords import hash_password, verify_password
from app.database.session import get_db
from app.models.enums import UserRole
from app.models.lifecycle import UserSession
from app.models.user import User
from app.schemas.auth import LoginRequest, RegisterRequest, TokenResponse, UserSummary
from app.services.audit import record_audit

router = APIRouter(tags=["Authentication"])
Db = Annotated[Session, Depends(get_db)]


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


@router.post("/register", response_model=UserSummary, status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest, db: Db, request: Request) -> User:
    if db.scalar(select(User).where(User.email == payload.email.lower())):
        raise HTTPException(status_code=409, detail="An account with this email already exists")
    role = UserRole.ADMIN if db.scalar(select(User.id).limit(1)) is None else UserRole.VIEWER
    user = User(full_name=payload.full_name.strip(), email=payload.email.lower(), password_hash=hash_password(payload.password), role=role)
    db.add(user)
    db.flush()
    record_audit(db, "USER_REGISTERED", "user", user.id, resource_id=str(user.id), ip_address=_ip(request))
    db.commit()
    return user


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: Db, request: Request) -> TokenResponse:
    user = db.scalar(select(User).where(User.email == payload.email.lower()))
    if user is None or not verify_password(payload.password, user.password_hash) or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Incorrect email or password")
    token, expires_at = create_access_token(str(user.id), user.role.value)
    db.add(UserSession(user_id=user.id, token_jti=decode_access_token(token)["jti"], expires_at=expires_at, ip_address=_ip(request)))
    record_audit(db, "LOGIN", "session", user.id, ip_address=_ip(request))
    db.commit()
    return TokenResponse(access_token=token, expires_at=expires_at, user=UserSummary.model_validate(user))


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(request: Request, user: Annotated[User, Depends(get_current_user)], db: Db) -> None:
    token = request.headers.get("authorization", "").removeprefix("Bearer ")
    try:
        jti = decode_access_token(token)["jti"]
        session = db.scalar(select(UserSession).where(UserSession.token_jti == jti, UserSession.user_id == user.id))
        if session:
            from datetime import datetime, timezone
            session.revoked_at = datetime.now(timezone.utc)
    except (KeyError, ValueError):
        pass
    record_audit(db, "LOGOUT", "session", user.id, ip_address=_ip(request))
    db.commit()
