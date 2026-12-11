from uuid import UUID

from sqlalchemy.orm import Session

from app.models.audit_log import AuditLog


def record_audit(db: Session, action: str, resource_type: str, user_id: UUID | None, *, resource_id: str | None = None, ip_address: str | None = None, details: str | None = None) -> None:
    db.add(AuditLog(action=action, resource_type=resource_type, resource_id=resource_id, user_id=user_id, ip_address=ip_address, details=details))
