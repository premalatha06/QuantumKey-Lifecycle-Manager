from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, EmailStr, Field

from app.models.enums import UserRole


class AuditResponse(BaseModel):
    id: str
    action: str
    resource_type: str
    resource_id: str | None
    ip_address: str | None
    details: str | None
    created_at: datetime
    user_id: str | None


class SecurityInsight(BaseModel):
    id: str
    severity: str
    title: str
    summary: str
    recommendation: str
    affected_count: int
    key_ids: list[str]
    key_names: list[str]


class UserUpdateRequest(BaseModel):
    full_name: str | None = Field(default=None, min_length=2, max_length=120)
    role: UserRole | None = None
    is_active: bool | None = None


class UserResponse(BaseModel):
    id: UUID
    full_name: str
    email: EmailStr
    role: UserRole
    is_active: bool
    created_at: datetime


class DashboardResponse(BaseModel):
    total_keys: int
    active_keys: int
    revoked_keys: int
    expired_keys: int
    expiring_soon: int
    algorithm_distribution: dict[str, int]
    recent_activities: list[AuditResponse]
    security_insights: list[SecurityInsight]
