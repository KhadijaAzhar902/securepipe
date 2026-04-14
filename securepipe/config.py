"""Runtime settings (environment variables, prefix SECUREPIPE_)."""

from __future__ import annotations

import os
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="SECUREPIPE_", extra="ignore")

    db_url: str = "sqlite:///securepipe.db"
    api_key: str | None = None
    max_upload_mb: int = Field(50, ge=1, le=500)
    # Server-side path scans are disabled unless roots are listed (os.pathsep separated).
    allowed_roots: str = ""
    max_scans: int = Field(500, ge=10)

    def roots(self) -> list[Path]:
        return [Path(p).resolve() for p in self.allowed_roots.split(os.pathsep) if p.strip()]
