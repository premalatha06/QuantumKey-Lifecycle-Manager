from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from app.core.config import get_settings
from app.database.base import Base
from app.database.session import engine
from app import models  # noqa: F401
from app.routes import audit, auth, dashboard, keys, protected_files, users

settings = get_settings()
app = FastAPI(title=settings.app_name, version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.include_router(auth.router)
app.include_router(keys.router)
app.include_router(audit.router)
app.include_router(users.router)
app.include_router(dashboard.router)
app.include_router(protected_files.router)


@app.on_event("startup")
def create_database_tables() -> None:
    Base.metadata.create_all(bind=engine)
    if engine.dialect.name == "postgresql":
        values = ("HMAC", "API_KEY", "IOT_DEVICE_KEY", "CLOUD_KMS_REFERENCE")
        with engine.begin() as connection:
            for value in values:
                connection.execute(text(f"ALTER TYPE keyalgorithm ADD VALUE IF NOT EXISTS '{value}'"))
            connection.execute(text("ALTER TABLE protected_files ALTER COLUMN key_id DROP NOT NULL"))
            connection.execute(text("ALTER TABLE protected_files ADD COLUMN IF NOT EXISTS key_destroyed_at TIMESTAMP WITH TIME ZONE"))
            connection.execute(text("ALTER TABLE protected_files ADD COLUMN IF NOT EXISTS lifecycle_state VARCHAR(40) NOT NULL DEFAULT 'active'"))
            connection.execute(text("ALTER TABLE protected_files ADD COLUMN IF NOT EXISTS threat_reason VARCHAR(500)"))


@app.get("/health", tags=["System"])
def health_check() -> dict[str, str]:
    return {"status": "healthy", "environment": settings.environment}
