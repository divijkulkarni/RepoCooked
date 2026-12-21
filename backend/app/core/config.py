"""Application configuration via environment variables (Pydantic Settings)."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

BACKEND_DIR = Path(__file__).resolve().parents[2]
REPO_ROOT = BACKEND_DIR.parent
DEFAULT_SAMPLES_DIR = REPO_ROOT / "sample-repositories"


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables and optional .env file."""

    model_config = SettingsConfigDict(
        env_file=(str(REPO_ROOT / ".env"), str(BACKEND_DIR / ".env")),
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_env: str = "development"
    public_origin: str = ""
    github_client_id: str = ""
    github_client_secret: str = Field(default="", repr=False)
    session_secret: str = Field(default="", repr=False)
    daily_scan_limit: int = 5
    global_queue_limit: int = 20
    app_name: str = "RepoCooked"
    log_level: str = "INFO"
    cors_origins: str = "http://localhost:5173,http://127.0.0.1:5173"
    allow_local_samples: bool = True

    # Database: PostgreSQL in production/Docker; SQLite zero-dependency fallback for local dev.
    database_url: str = f"sqlite:///{(BACKEND_DIR / 'codeguard.db').as_posix()}"

    # Repository ingestion security limits
    allowed_github_hosts: str = "github.com"
    allowed_download_hosts: str = "api.github.com,codeload.github.com"
    max_archive_bytes: int = 50 * 1024 * 1024       # 50 MB compressed
    max_extracted_bytes: int = 100 * 1024 * 1024    # 100 MB extracted
    max_files: int = 2500
    max_file_bytes: int = 1 * 1024 * 1024           # 1 MB per source file
    download_timeout_seconds: int = 45
    analyzer_timeout_seconds: int = 120
    scan_total_timeout_seconds: int = 300
    github_token: str | None = Field(default=None, repr=False)

    # AI provider configuration
    ai_provider: Literal["gemini", "openai", "groq", "deterministic"] = "deterministic"
    groq_api_key: str | None = Field(default=None, repr=False)
    groq_model: str = "openai/gpt-oss-20b"
    gemini_api_key: str | None = Field(default=None, repr=False)
    gemini_model: str = "gemini-2.0-flash"
    openai_api_key: str | None = Field(default=None, repr=False)
    openai_model: str = "gpt-4o-mini"
    openai_base_url: str = "https://api.openai.com/v1"
    ai_max_auto_explain_findings: int = 5
    ai_timeout_seconds: int = 30

    # Analyzer config
    semgrep_config: str = ""  # Empty -> bundled offline CodeGuard YAML ruleset
    max_snippet_lines: int = 20
    data_retention_days: int = 30

    # Local sample directory (strictly confined when allow_local_samples=True)
    samples_dir: Path = DEFAULT_SAMPLES_DIR

    @field_validator("ai_provider", mode="before")
    @classmethod
    def _normalize_provider(cls, value: str) -> str:
        cleaned = (value or "deterministic").strip().lower()
        if cleaned not in {"gemini", "openai", "groq", "deterministic"}:
            return "deterministic"
        return cleaned

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def allowed_github_host_set(self) -> set[str]:
        return {h.strip().lower() for h in self.allowed_github_hosts.split(",") if h.strip()}

    @property
    def allowed_download_host_set(self) -> set[str]:
        return {h.strip().lower() for h in self.allowed_download_hosts.split(",") if h.strip()}

    @property
    def ai_key_configured(self) -> bool:
        if self.ai_provider == "groq":
            return bool((self.groq_api_key or "").strip())
        if self.ai_provider == "gemini":
            return bool(self.gemini_api_key and self.gemini_api_key.strip())
        if self.ai_provider == "openai":
            return bool(self.openai_api_key and self.openai_api_key.strip())
        return False

    @property
    def effective_ai_provider(self) -> str:
        if self.ai_provider == "groq" and self.ai_key_configured:
            return f"groq ({self.groq_model})"
        if self.ai_provider == "gemini" and self.ai_key_configured:
            return f"gemini ({self.gemini_model})"
        if self.ai_provider == "openai" and self.ai_key_configured:
            return f"openai ({self.openai_model})"
        return "deterministic-fallback"

    @property
    def database_dialect(self) -> str:
        if self.database_url.startswith("postgresql"):
            return "postgresql"
        if self.database_url.startswith("sqlite"):
            return "sqlite"
        return "other"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()
