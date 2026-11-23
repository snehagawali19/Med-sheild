from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_env: Literal["development", "test", "production"] = "development"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    max_request_bytes: int = Field(default=1_000_000, gt=0)
    spacy_model: str = "en_core_web_sm"

    # Upstream LLM. "mock" answers in-process and never touches the network.
    llm_provider: Literal["mock", "openai"] = "mock"
    llm_base_url: str = "https://api.openai.com/v1"
    llm_model: str = "gpt-6-luna"
    llm_api_key: SecretStr | None = None
    llm_timeout_seconds: float = Field(default=30, gt=0, le=300)

    # SQLite by default so the app runs without Docker. Point this at PostgreSQL
    # later with: postgresql+asyncpg://user:pass@localhost:5432/medshield
    database_url: str = "sqlite+aiosqlite:///./medshield.db"
    audit_hmac_key: SecretStr | None = None
    audit_hmac_key_version: str = "v1"

    @field_validator("llm_base_url")
    @classmethod
    def _check_base_url(cls, value: str) -> str:
        if not value.startswith(("https://", "http://")):
            raise ValueError("llm_base_url must be an http(s) URL")
        return value.rstrip("/")


@lru_cache
def get_settings() -> Settings:
    return Settings()
