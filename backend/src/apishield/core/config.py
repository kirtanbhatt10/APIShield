"""Application configuration loaded from environment variables (prefix ``APISHIELD_``)."""

from __future__ import annotations

import secrets
from functools import lru_cache
from typing import Annotated, Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="APISHIELD_", env_file=".env", extra="ignore", case_sensitive=False
    )

    env: Literal["development", "test", "production"] = "development"
    secret_key: str = Field(default_factory=lambda: secrets.token_urlsafe(48))
    encryption_key: str = ""
    access_token_minutes: int = 60

    database_url: str = "sqlite:///./apishield.db"

    cors_origins: Annotated[list[str], NoDecode] = ["http://localhost:5173"]
    allow_registration: bool = True

    allow_private_targets: bool = False
    max_upload_bytes: int = 5 * 1024 * 1024

    worker_mode: Literal["local", "redis"] = "local"
    redis_url: str = "redis://localhost:6379/0"

    ai_provider: Literal["none", "openai", "anthropic", "gemini", "ollama"] = "none"
    ai_model: str = ""
    ai_base_url: str = ""
    ai_api_key: str = ""
    ai_timeout_seconds: float = 30.0

    @field_validator("cors_origins", mode="before")
    @classmethod
    def _split_origins(cls, v: object) -> object:
        if isinstance(v, str):
            if v.strip().startswith("["):
                import json

                return json.loads(v)
            return [o.strip() for o in v.split(",") if o.strip()]
        return v

    @property
    def is_production(self) -> bool:
        return self.env == "production"


@lru_cache
def get_settings() -> Settings:
    return Settings()
