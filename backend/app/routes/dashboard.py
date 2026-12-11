from datetime import datetime, timedelta, timezone
from typing import Annotated

from fastapi import APIRouter, Depends
from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_user
from app.database.session import get_db
from app.models.audit_log import AuditLog
from app.models.enums import KeyAlgorithm, KeyStatus
from app.models.key import CryptographicKey
from app.models.user import User
from app.schemas.common import AuditResponse, DashboardResponse, SecurityInsight

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])


def _security_insights(keys: list[CryptographicKey], now: datetime) -> list[SecurityInsight]:
    active = [key for key in keys if key.status == KeyStatus.ACTIVE]
    due = now + timedelta(days=30)
    groups: list[tuple[str, str, str, str, list[CryptographicKey]]] = []

    expired = [key for key in keys if key.status == KeyStatus.EXPIRED or (key.status == KeyStatus.ACTIVE and key.expires_at and key.expires_at <= now)]
    if expired:
        groups.append(("high", "Expired keys need attention", "These keys have reached their expiry date or are marked expired in the inventory.", "Rotate or revoke each key, then update any service that depends on it.", expired))

    expiring = [key for key in active if key.expires_at and now < key.expires_at <= due]
    if expiring:
        groups.append(("medium", "Keys expire within 30 days", "Plan replacement before these active keys reach their expiry date.", "Schedule rotation with the owning service and verify the replacement is in use.", expiring))

    no_expiry = [key for key in active if key.expires_at is None]
    if no_expiry:
        groups.append(("low", "Active keys have no expiry date", "These keys have no recorded end date, so they may remain in service indefinitely.", "Set an expiry that matches your key policy, or document why this key is exempt.", no_expiry))

    old = [key for key in active if key.created_at and key.created_at <= now - timedelta(days=365)]
    if old:
        groups.append(("medium", "Active keys are over one year old", "Age alone does not prove compromise, but long-lived keys deserve a rotation review.", "Check the rotation policy for each key and rotate where required.", old))

    weak = [key for key in active if (key.algorithm == KeyAlgorithm.RSA and key.key_size < 2048) or (key.algorithm == KeyAlgorithm.ECC and key.key_size < 256) or (key.algorithm == KeyAlgorithm.AES and key.key_size < 128) or (key.algorithm == KeyAlgorithm.HMAC and key.key_size < 256)]
    if weak:
        groups.append(("high", "Legacy key parameters need review", "One or more stored keys fall below the configured minimum size checks.", "Replace these keys with approved parameters and check that dependent services have migrated.", weak))

    classical = [key for key in active if key.algorithm in {KeyAlgorithm.RSA, KeyAlgorithm.ECC}]
    if classical:
        groups.append(("info", "Plan for post-quantum migration", "RSA and ECC are classical public-key algorithms. This is a long-term planning signal, not evidence of a current compromise.", "Inventory the systems using these keys and plan a standards-based post-quantum transition where appropriate.", classical))

    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    groups.sort(key=lambda group: (order[group[0]], group[1]))
    return [SecurityInsight(id=title.lower().replace(" ", "-"), severity=severity, title=title, summary=summary, recommendation=recommendation, affected_count=len(affected), key_ids=[str(key.id) for key in affected[:50]], key_names=[key.name for key in affected[:5]]) for severity, title, summary, recommendation, affected in groups]


@router.get("", response_model=DashboardResponse)
def dashboard(db: Annotated[Session, Depends(get_db)], _: Annotated[User, Depends(get_current_user)]) -> DashboardResponse:
    now = datetime.now(timezone.utc)
    expiring = now + timedelta(days=30)
    total = db.scalar(select(func.count()).select_from(CryptographicKey)) or 0
    active = db.scalar(select(func.count()).select_from(CryptographicKey).where(CryptographicKey.status == KeyStatus.ACTIVE, (CryptographicKey.expires_at.is_(None)) | (CryptographicKey.expires_at > now))) or 0
    revoked = db.scalar(select(func.count()).select_from(CryptographicKey).where(CryptographicKey.status == KeyStatus.REVOKED)) or 0
    expired = db.scalar(select(func.count()).select_from(CryptographicKey).where(or_(CryptographicKey.status == KeyStatus.EXPIRED, and_(CryptographicKey.status == KeyStatus.ACTIVE, CryptographicKey.expires_at < now)))) or 0
    expiring_soon = db.scalar(select(func.count()).select_from(CryptographicKey).where(CryptographicKey.expires_at.between(now, expiring), CryptographicKey.status == KeyStatus.ACTIVE)) or 0
    distribution = {algorithm.value: db.scalar(select(func.count()).select_from(CryptographicKey).where(CryptographicKey.algorithm == algorithm)) or 0 for algorithm in KeyAlgorithm}
    recent = db.scalars(select(AuditLog).order_by(AuditLog.created_at.desc()).limit(8)).all()
    activities = [AuditResponse(id=str(item.id), action=item.action, resource_type=item.resource_type, resource_id=item.resource_id, ip_address=item.ip_address, details=item.details, created_at=item.created_at, user_id=str(item.user_id) if item.user_id else None) for item in recent]
    keys = list(db.scalars(select(CryptographicKey).order_by(CryptographicKey.created_at.desc())).all())
    return DashboardResponse(total_keys=total, active_keys=active, revoked_keys=revoked, expired_keys=expired, expiring_soon=expiring_soon, algorithm_distribution=distribution, recent_activities=activities, security_insights=_security_insights(keys, now))

