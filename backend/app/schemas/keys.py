from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from app.models.enums import KeyAlgorithm, KeyStatus


class KeyCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    algorithm: KeyAlgorithm
    key_size: int
    expires_at: datetime | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class KeyUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    expires_at: datetime | None = None
    metadata: dict[str, Any] | None = None


class RevokeRequest(BaseModel):
    reason: str = Field(min_length=3, max_length=500)


class KeyResponse(BaseModel):
    id: str
    name: str
    algorithm: KeyAlgorithm
    key_size: int
    status: KeyStatus
    public_material: str | None
    metadata: dict[str, Any]
    expires_at: datetime | None
    created_at: datetime
    updated_at: datetime
    owner_id: str

