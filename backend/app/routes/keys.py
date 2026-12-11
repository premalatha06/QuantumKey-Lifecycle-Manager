from datetime import datetime, timezone
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_user, require_roles
from app.database.session import get_db
from app.models.enums import KeyStatus, UserRole
from app.models.key import CryptographicKey
from app.models.lifecycle import RevocationHistory, RotationHistory
from app.models.protected_file import ProtectedFile
from app.models.user import User
from app.schemas.keys import KeyCreateRequest, KeyResponse, KeyUpdateRequest, RevokeRequest
from app.services.audit import record_audit
from app.services.crypto import encrypt_key_material, generate_key_material

router = APIRouter(prefix="/keys", tags=["Key Management"])
Db = Annotated[Session, Depends(get_db)]
KeyReader = Annotated[User, Depends(require_roles(UserRole.ADMIN, UserRole.SECURITY_OFFICER, UserRole.AUDITOR, UserRole.VIEWER))]
KeyWriter = Annotated[User, Depends(require_roles(UserRole.ADMIN, UserRole.SECURITY_OFFICER))]


def serialize(item: CryptographicKey) -> KeyResponse:
    return KeyResponse(id=str(item.id), name=item.name, algorithm=item.algorithm, key_size=item.key_size, status=item.status, public_material=item.public_material, metadata=item.metadata_json, expires_at=item.expires_at, created_at=item.created_at, updated_at=item.updated_at, owner_id=str(item.owner_id))


@router.get("", response_model=list[KeyResponse])
def list_keys(db: Db, _: KeyReader, query: str | None = None, key_status: KeyStatus | None = None) -> list[KeyResponse]:
    statement = select(CryptographicKey).order_by(CryptographicKey.created_at.desc())
    if query:
        statement = statement.where(or_(CryptographicKey.name.ilike(f"%{query}%"), CryptographicKey.algorithm.ilike(f"%{query}%")))
    if key_status:
        statement = statement.where(CryptographicKey.status == key_status)
    return [serialize(item) for item in db.scalars(statement).all()]


@router.post("", response_model=KeyResponse, status_code=status.HTTP_201_CREATED)
def create_key(payload: KeyCreateRequest, db: Db, request: Request, user: KeyWriter) -> KeyResponse:
    try:
        material, public_material = generate_key_material(payload.algorithm, payload.key_size)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    item = CryptographicKey(name=payload.name.strip(), algorithm=payload.algorithm, key_size=payload.key_size, encrypted_material=encrypt_key_material(material), public_material=public_material, metadata_json=payload.metadata, expires_at=payload.expires_at, owner_id=user.id)
    db.add(item)
    db.flush()
    record_audit(db, "KEY_GENERATED", "key", user.id, resource_id=str(item.id), ip_address=request.client.host if request.client else None, details=item.name)
    db.commit(); db.refresh(item)
    return serialize(item)


def _key_or_404(db: Session, key_id: UUID) -> CryptographicKey:
    item = db.get(CryptographicKey, key_id)
    if not item:
        raise HTTPException(status_code=404, detail="Key not found")
    return item


@router.put("/{key_id}", response_model=KeyResponse)
def update_key(key_id: UUID, payload: KeyUpdateRequest, db: Db, user: KeyWriter) -> KeyResponse:
    item = _key_or_404(db, key_id)
    if payload.name is not None: item.name = payload.name.strip()
    if payload.expires_at is not None: item.expires_at = payload.expires_at
    if payload.metadata is not None: item.metadata_json = payload.metadata
    record_audit(db, "KEY_METADATA_UPDATED", "key", user.id, resource_id=str(item.id))
    db.commit(); db.refresh(item)
    return serialize(item)


@router.delete("/{key_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_key(key_id: UUID, db: Db, user: Annotated[User, Depends(require_roles(UserRole.ADMIN))]) -> None:
    item = _key_or_404(db, key_id)
    if db.scalar(select(ProtectedFile.id).where(ProtectedFile.key_id == item.id).limit(1)):
        raise HTTPException(status_code=409, detail="This key protects files. Delete or re-encrypt those files first.")
    record_audit(db, "KEY_DELETED", "key", user.id, resource_id=str(item.id), details=item.name)
    db.delete(item); db.commit()


@router.post("/{key_id}/rotate", response_model=KeyResponse)
def rotate_key(key_id: UUID, db: Db, request: Request, user: KeyWriter) -> KeyResponse:
    previous = _key_or_404(db, key_id)
    if previous.status != KeyStatus.ACTIVE:
        raise HTTPException(status_code=409, detail="Only active keys can be rotated")
    material, public_material = generate_key_material(previous.algorithm, previous.key_size)
    replacement_expiry = None
    if previous.expires_at is not None and previous.created_at is not None:
        original_lifetime = previous.expires_at - previous.created_at
        if original_lifetime.total_seconds() > 0:
            replacement_expiry = datetime.now(timezone.utc) + original_lifetime
    replacement = CryptographicKey(name=f"{previous.name} (rotated)", algorithm=previous.algorithm, key_size=previous.key_size, encrypted_material=encrypt_key_material(material), public_material=public_material, metadata_json=previous.metadata_json, expires_at=replacement_expiry, owner_id=user.id)
    previous.status = KeyStatus.ROTATED
    db.add(replacement); db.flush(); db.add(RotationHistory(previous_key_id=previous.id, new_key_id=replacement.id, rotated_by_id=user.id))
    record_audit(db, "KEY_ROTATED", "key", user.id, resource_id=str(previous.id), ip_address=request.client.host if request.client else None, details=f"Replacement: {replacement.id}")
    db.commit(); db.refresh(replacement)
    return serialize(replacement)


@router.post("/{key_id}/revoke", response_model=KeyResponse)
def revoke_key(key_id: UUID, payload: RevokeRequest, db: Db, request: Request, user: KeyWriter) -> KeyResponse:
    item = _key_or_404(db, key_id)
    if item.status == KeyStatus.REVOKED:
        raise HTTPException(status_code=409, detail="Key is already revoked")
    item.status = KeyStatus.REVOKED
    db.add(RevocationHistory(key_id=item.id, revoked_by_id=user.id, reason=payload.reason))
    record_audit(db, "KEY_REVOKED", "key", user.id, resource_id=str(item.id), ip_address=request.client.host if request.client else None, details=payload.reason)
    db.commit(); db.refresh(item)
    return serialize(item)



