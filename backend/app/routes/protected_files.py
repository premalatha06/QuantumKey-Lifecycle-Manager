from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import os

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile, status
from starlette.background import BackgroundTask
from fastapi.responses import FileResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.auth.dependencies import require_roles
from app.core.config import get_settings
from app.database.session import get_db
from app.models.enums import KeyAlgorithm, KeyStatus, UserRole
from app.models.key import CryptographicKey
from app.models.protected_file import ProtectedFile
from app.models.user import User
from app.schemas.files import ProtectedFileResponse
from app.services.audit import record_audit
from app.services.crypto import decrypt_key_material, encrypt_key_material, generate_key_material

router = APIRouter(prefix="/protected-files", tags=["Protected Files"])
Db = Annotated[Session, Depends(get_db)]
FileReader = Annotated[User, Depends(require_roles(UserRole.ADMIN, UserRole.SECURITY_OFFICER, UserRole.AUDITOR))]
FileOperator = Annotated[User, Depends(require_roles(UserRole.ADMIN, UserRole.SECURITY_OFFICER))]
MAX_FILE_SIZE = 25 * 1024 * 1024
BLOCKED_EXTENSIONS = {".bat", ".cmd", ".com", ".exe", ".js", ".msi", ".ps1", ".scr", ".vbs"}
EICAR_MARKER = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE"


def storage_dir() -> Path:
    directory = get_settings().protected_storage_path()
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def serialize(item: ProtectedFile) -> ProtectedFileResponse:
    return ProtectedFileResponse(
        id=str(item.id), original_filename=item.original_filename, content_type=item.content_type,
        plaintext_size=item.plaintext_size, encrypted_size=item.encrypted_size, key_id=str(item.key_id) if item.key_id else None,
        uploaded_by_id=str(item.uploaded_by_id), created_at=item.created_at, last_decrypted_at=item.last_decrypted_at,
        key_destroyed_at=item.key_destroyed_at, lifecycle_state=item.lifecycle_state, threat_reason=item.threat_reason,
    )


def inspect_upload(filename: str, content: bytes) -> str | None:
    if Path(filename).suffix.lower() in BLOCKED_EXTENSIONS:
        return "Potentially dangerous executable content was blocked by file policy"
    if EICAR_MARKER in content:
        return "Antivirus test signature detected"
    return None


def create_file_key(filename: str, content_type: str | None, user: User) -> tuple[CryptographicKey, bytes]:
    material, _ = generate_key_material(KeyAlgorithm.AES, 256)
    key = CryptographicKey(name=f"Auto AES key · {Path(filename).name}", algorithm=KeyAlgorithm.AES, key_size=256, encrypted_material=encrypt_key_material(material), metadata_json={"automated": True, "ephemeral": True, "file_name": Path(filename).name, "file_type": content_type or "unknown", "purpose": "Automatic per-file AES-GCM protection"}, owner_id=user.id)
    return key, material


def destroy_file_key(key: CryptographicKey, item: ProtectedFile) -> None:
    key.encrypted_material = b""
    key.status = KeyStatus.REVOKED
    key.metadata_json = {**key.metadata_json, "cryptographically_destroyed": True, "destroyed_at": datetime.now(timezone.utc).isoformat()}
    item.key_id = None
    item.key_destroyed_at = datetime.now(timezone.utc)


def load_active_file_key(db: Session, item: ProtectedFile) -> CryptographicKey:
    if item.lifecycle_state != "active" or item.key_id is None:
        raise HTTPException(status_code=409, detail="This file's one-time key has been destroyed or the file is quarantined")
    key = db.get(CryptographicKey, item.key_id)
    if key is None or key.algorithm != KeyAlgorithm.AES or key.status != KeyStatus.ACTIVE:
        raise HTTPException(status_code=409, detail="The automatic file key is no longer active")
    return key


def encrypt_payload(key: bytes, key_id: UUID, plaintext: bytes) -> bytes:
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, str(key_id).encode())


def decrypt_payload(key: CryptographicKey, encrypted_path: Path) -> bytes:
    payload = encrypted_path.read_bytes()
    if len(payload) < 13:
        raise ValueError("Encrypted payload is incomplete")
    return AESGCM(decrypt_key_material(key.encrypted_material)).decrypt(payload[:12], payload[12:], str(key.id).encode())


@router.get("", response_model=list[ProtectedFileResponse])
def list_protected_files(db: Db, _: FileReader) -> list[ProtectedFileResponse]:
    records = db.scalars(select(ProtectedFile).order_by(ProtectedFile.created_at.desc())).all()
    return [serialize(item) for item in records]


@router.post("", response_model=ProtectedFileResponse, status_code=status.HTTP_201_CREATED)
async def encrypt_and_store_file(
    request: Request,
    db: Db,
    user: FileOperator,
    file: Annotated[UploadFile, File()],
) -> ProtectedFileResponse:
    if not file.filename:
        raise HTTPException(status_code=422, detail="Choose a file to encrypt")
    plaintext = await file.read(MAX_FILE_SIZE + 1)
    if not plaintext:
        raise HTTPException(status_code=422, detail="Empty files cannot be encrypted")
    if len(plaintext) > MAX_FILE_SIZE:
        raise HTTPException(status_code=413, detail="Files must be 25 MB or smaller")
    filename = Path(file.filename).name
    threat = inspect_upload(filename, plaintext)
    if threat:
        record_audit(db, "THREAT_DETECTED", "upload", user.id, ip_address=request.client.host if request.client else None, details=f"{filename}: {threat}")
        db.commit()
        raise HTTPException(status_code=422, detail=f"Upload quarantined: {threat}")
    key, key_material = create_file_key(filename, file.content_type, user)
    db.add(key)
    db.flush()
    encrypted_payload = encrypt_payload(key_material, key.id, plaintext)
    encrypted_filename = f"{uuid4().hex}.qkenc"
    encrypted_path = storage_dir() / encrypted_filename
    encrypted_path.write_bytes(encrypted_payload)
    item = ProtectedFile(
        original_filename=filename, content_type=file.content_type, encrypted_filename=encrypted_filename,
        plaintext_size=len(plaintext), encrypted_size=len(encrypted_payload), key_id=key.id,
        uploaded_by_id=user.id, lifecycle_state="active",
    )
    db.add(item)
    db.flush()
    record_audit(db, "FILE_ENCRYPTED", "protected_file", user.id, resource_id=str(item.id), ip_address=request.client.host if request.client else None, details=f"{item.original_filename}; automatic unique AES-256 key {key.id}")
    db.commit()
    db.refresh(item)
    return serialize(item)


@router.post("/{file_id}/decrypt")
def decrypt_file(file_id: UUID, request: Request, db: Db, user: FileOperator) -> FileResponse:
    item = db.get(ProtectedFile, file_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Protected file not found")
    key = load_active_file_key(db, item)
    encrypted_path = storage_dir() / item.encrypted_filename
    if not encrypted_path.is_file():
        raise HTTPException(status_code=404, detail="Encrypted file content is unavailable")
    try:
        plaintext = decrypt_payload(key, encrypted_path)
    except Exception as error:
        item.lifecycle_state = "quarantined"
        item.threat_reason = "AES-GCM integrity verification failed: possible ciphertext tampering"
        destroy_file_key(key, item)
        record_audit(db, "THREAT_DETECTED", "protected_file", user.id, resource_id=str(item.id), ip_address=request.client.host if request.client else None, details=item.threat_reason)
        db.commit()
        raise HTTPException(status_code=409, detail="Threat detected: file integrity failed and its key was invalidated") from error
    download_path = storage_dir() / f"download-{uuid4().hex}"
    download_path.write_bytes(plaintext)
    item.last_decrypted_at = datetime.now(timezone.utc)
    item.lifecycle_state = "decrypted_key_destroyed"
    destroy_file_key(key, item)
    record_audit(db, "FILE_DECRYPTED_KEY_DESTROYED", "protected_file", user.id, resource_id=str(item.id), ip_address=request.client.host if request.client else None, details=f"{item.original_filename}; one-time automatic key cryptographically destroyed")
    db.commit()
    return FileResponse(download_path, media_type=item.content_type or "application/octet-stream", filename=item.original_filename, background=BackgroundTask(download_path.unlink, missing_ok=True))


@router.post("/{file_id}/security-event", response_model=ProtectedFileResponse)
def rotate_after_security_event(file_id: UUID, request: Request, db: Db, user: FileOperator) -> ProtectedFileResponse:
    """Integration point for an EDR/SIEM suspicious-access signal."""
    item = db.get(ProtectedFile, file_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Protected file not found")
    old_key = load_active_file_key(db, item)
    encrypted_path = storage_dir() / item.encrypted_filename
    try:
        plaintext = decrypt_payload(old_key, encrypted_path)
    except Exception as error:
        item.lifecycle_state = "quarantined"
        item.threat_reason = "AES-GCM integrity verification failed: possible ciphertext tampering"
        destroy_file_key(old_key, item)
        record_audit(db, "THREAT_DETECTED", "protected_file", user.id, resource_id=str(item.id), ip_address=request.client.host if request.client else None, details=item.threat_reason)
        db.commit()
        raise HTTPException(status_code=409, detail="Threat detected: file was quarantined and old key invalidated") from error
    new_key, new_material = create_file_key(item.original_filename, item.content_type, user)
    db.add(new_key)
    db.flush()
    encrypted_path.write_bytes(encrypt_payload(new_material, new_key.id, plaintext))
    old_key.status = KeyStatus.ROTATED
    old_key.encrypted_material = b""
    old_key.metadata_json = {**old_key.metadata_json, "invalidated_by_threat": True}
    item.key_id = new_key.id
    item.threat_reason = "Suspicious access signal received; file automatically re-encrypted with replacement key"
    record_audit(db, "THREAT_DETECTED", "protected_file", user.id, resource_id=str(item.id), ip_address=request.client.host if request.client else None, details=item.threat_reason)
    record_audit(db, "FILE_KEY_AUTO_ROTATED", "protected_file", user.id, resource_id=str(item.id), details=f"Old key {old_key.id} invalidated; replacement key {new_key.id}")
    db.commit()
    db.refresh(item)
    return serialize(item)


@router.delete("/{file_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_protected_file(file_id: UUID, db: Db, user: Annotated[User, Depends(require_roles(UserRole.ADMIN))]) -> None:
    item = db.get(ProtectedFile, file_id)
    if item is None:
        raise HTTPException(status_code=404, detail="Protected file not found")
    encrypted_path = storage_dir() / item.encrypted_filename
    encrypted_path.unlink(missing_ok=True)
    record_audit(db, "FILE_DELETED", "protected_file", user.id, resource_id=str(item.id), details=item.original_filename)
    db.delete(item)
    db.commit()
