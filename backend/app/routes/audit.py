from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.dependencies import require_roles
from app.database.session import get_db
from app.models.audit_log import AuditLog
from app.models.enums import UserRole
from app.models.user import User
from app.schemas.common import AuditResponse

router = APIRouter(prefix="/audit", tags=["Audit"])


@router.get("", response_model=list[AuditResponse])
def list_audit_logs(
    db: Annotated[Session, Depends(get_db)],
    _: Annotated[User, Depends(require_roles(UserRole.ADMIN, UserRole.AUDITOR))],
    limit: int = 50,
) -> list[AuditResponse]:
    logs = db.scalars(select(AuditLog).order_by(AuditLog.created_at.desc()).limit(min(max(limit, 1), 200))).all()
    return [AuditResponse(id=str(log.id), action=log.action, resource_type=log.resource_type, resource_id=log.resource_id, ip_address=log.ip_address, details=log.details, created_at=log.created_at, user_id=str(log.user_id) if log.user_id else None) for log in logs]
