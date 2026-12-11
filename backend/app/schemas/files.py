from datetime import datetime

from pydantic import BaseModel


class ProtectedFileResponse(BaseModel):
    id: str
    original_filename: str
    content_type: str | None
    plaintext_size: int
    encrypted_size: int
    key_id: str | None
    uploaded_by_id: str
    created_at: datetime
    last_decrypted_at: datetime | None
    key_destroyed_at: datetime | None
    lifecycle_state: str
    threat_reason: str | None
