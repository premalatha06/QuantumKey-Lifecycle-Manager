from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.dependencies import require_roles
from app.database.session import get_db
from app.models.enums import UserRole
from app.models.user import User
from app.schemas.common import UserResponse, UserUpdateRequest
from app.services.audit import record_audit

router = APIRouter(prefix="/users", tags=["User Management"])
Admin = Annotated[User, Depends(require_roles(UserRole.ADMIN))]
Db = Annotated[Session, Depends(get_db)]


def serialize(user: User) -> UserResponse:
    return UserResponse(id=str(user.id), full_name=user.full_name, email=user.email, role=user.role, is_active=user.is_active, created_at=user.created_at)


@router.get("", response_model=list[UserResponse])
def list_users(db: Db, _: Admin) -> list[UserResponse]:
    return [serialize(user) for user in db.scalars(select(User).order_by(User.created_at.desc())).all()]


@router.put("/{user_id}", response_model=UserResponse)
def update_user(user_id: UUID, payload: UserUpdateRequest, db: Db, admin: Admin) -> UserResponse:
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if payload.full_name is not None: user.full_name = payload.full_name.strip()
    if payload.role is not None: user.role = payload.role
    if payload.is_active is not None:
        if user.id == admin.id and not payload.is_active:
            raise HTTPException(status_code=409, detail="You cannot deactivate your own account")
        user.is_active = payload.is_active
    record_audit(db, "USER_UPDATED", "user", admin.id, resource_id=str(user.id))
    db.commit(); db.refresh(user)
    return serialize(user)
