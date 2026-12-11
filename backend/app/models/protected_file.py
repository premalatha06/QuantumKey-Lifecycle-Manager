from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import DateTime, ForeignKey, Integer, String, func
from sqlalchemy.orm import Mapped, mapped_column

from app.database.base import Base


class ProtectedFile(Base):
    __tablename__ = "protected_files"

    id: Mapped[UUID] = mapped_column(primary_key=True, default=uuid4)
    original_filename: Mapped[str] = mapped_column(String(255))
    content_type: Mapped[str | None] = mapped_column(String(150), nullable=True)
    encrypted_filename: Mapped[str] = mapped_column(String(100), unique=True)
    plaintext_size: Mapped[int] = mapped_column(Integer)
    encrypted_size: Mapped[int] = mapped_column(Integer)
    key_id: Mapped[UUID | None] = mapped_column(ForeignKey("keys.id"), nullable=True, index=True)
    uploaded_by_id: Mapped[UUID] = mapped_column(ForeignKey("users.id"), index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_decrypted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    key_destroyed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    lifecycle_state: Mapped[str] = mapped_column(String(40), default="active", index=True)
    threat_reason: Mapped[str | None] = mapped_column(String(500), nullable=True)
