from collections.abc import Callable
from typing import Annotated
from datetime import datetime, timezone
from uuid import UUID

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jwt import InvalidTokenError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.jwt import decode_access_token
from app.database.session import get_db
from app.models.enums import UserRole
from app.models.lifecycle import UserSession
from app.models.user import User

bearer_scheme = HTTPBearer()


def get_current_user(credentials: Annotated[HTTPAuthorizationCredentials, Depends(bearer_scheme)], db: Annotated[Session, Depends(get_db)]) -> User:
    try:
        payload = decode_access_token(credentials.credentials)
        user = db.get(User, UUID(payload["sub"]))
        session = db.scalar(select(UserSession).where(UserSession.token_jti == payload["jti"]))
    except (InvalidTokenError, KeyError, ValueError):
        user = None
    if user is None or not user.is_active or session is None or session.revoked_at is not None or session.expires_at < datetime.now(timezone.utc):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or inactive session")
    return user


def require_roles(*roles: UserRole) -> Callable:
    def validate(user: Annotated[User, Depends(get_current_user)]) -> User:
        if user.role not in roles:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient permissions")
        return user
    return validate
