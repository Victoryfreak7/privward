"""Environment-driven settings with fail-closed security defaults."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal
from urllib.parse import urlparse

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _default_catalogue_path() -> Path:
    """Resolve ``rules/dpdp/v2026.12/catalogue.yaml`` from the monorepo layout."""
    repo_candidate = Path(__file__).resolve().parents[4] / "rules" / "dpdp" / "v2026.12"
    candidate = repo_candidate / "catalogue.yaml"
    if candidate.is_file():
        return candidate
    return Path.cwd() / "rules" / "dpdp" / "v2026.12" / "catalogue.yaml"


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    environment: Literal["development", "test", "staging", "production"] = Field(
        default="development",
        validation_alias="PRIVWARD_ENV",
    )
    database_url: str = Field(
        default="sqlite:///./privward_api.db",
        validation_alias="DATABASE_URL",
    )
    auth_enabled: bool = Field(
        default=True,
        validation_alias="PRIVWARD_AUTH_ENABLED",
    )
    cors_origins_raw: str = Field(
        default="",
        validation_alias="PRIVWARD_CORS_ORIGINS",
    )
    cors_allow_credentials: bool = Field(
        default=True,
        validation_alias="PRIVWARD_CORS_ALLOW_CREDENTIALS",
    )
    catalogue_path: Path = Field(
        default_factory=_default_catalogue_path,
        validation_alias="PRIVWARD_CATALOGUE_PATH",
    )
    max_scan_payload_bytes: int = Field(
        default=2 * 1024 * 1024,
        ge=1024,
        le=20 * 1024 * 1024,
        validation_alias="PRIVWARD_API_MAX_SCAN_PAYLOAD_BYTES",
    )
    max_webhook_payload_bytes: int = Field(
        default=1 * 1024 * 1024,
        ge=1024,
        le=5 * 1024 * 1024,
        validation_alias="PRIVWARD_API_MAX_WEBHOOK_PAYLOAD_BYTES",
    )
    github_webhook_secret: str | None = Field(
        default=None,
        repr=False,
        validation_alias="PRIVWARD_GITHUB_WEBHOOK_SECRET",
    )
    github_oauth_client_id: str | None = Field(
        default=None,
        validation_alias="PRIVWARD_GITHUB_OAUTH_CLIENT_ID",
    )
    github_oauth_client_secret: str | None = Field(
        default=None,
        repr=False,
        validation_alias="PRIVWARD_GITHUB_OAUTH_CLIENT_SECRET",
    )
    github_oauth_redirect_uri: str | None = Field(
        default=None,
        validation_alias="PRIVWARD_GITHUB_OAUTH_REDIRECT_URI",
    )
    session_ttl_hours: int = Field(
        default=24,
        ge=1,
        le=720,
        validation_alias="PRIVWARD_SESSION_TTL_HOURS",
    )
    max_findings_per_scan: int = Field(
        default=1000,
        ge=1,
        le=5000,
        validation_alias="PRIVWARD_API_MAX_FINDINGS_PER_SCAN",
    )
    auto_init_db: bool = Field(
        default=True,
        validation_alias="PRIVWARD_AUTO_INIT_DB",
    )
    enable_docs: bool = Field(
        default=False,
        validation_alias="PRIVWARD_ENABLE_DOCS",
    )

    @property
    def cors_origins(self) -> list[str]:
        """Parse comma-separated CORS allowlist origins."""
        if not self.cors_origins_raw.strip():
            return []
        return [origin.strip() for origin in self.cors_origins_raw.split(",") if origin.strip()]

    @property
    def is_sqlite(self) -> bool:
        return self.database_url.startswith("sqlite")

    @property
    def github_oauth_configured(self) -> bool:
        return bool(
            self.github_oauth_client_id
            and self.github_oauth_client_secret
            and self.github_oauth_redirect_uri
        )

    @field_validator("database_url")
    @classmethod
    def _validate_database_url(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("DATABASE_URL must not be empty.")
        return cleaned

    @field_validator(
        "github_webhook_secret",
        "github_oauth_client_id",
        "github_oauth_client_secret",
        "github_oauth_redirect_uri",
    )
    @classmethod
    def _normalize_optional_secret(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None

    @model_validator(mode="after")
    def _enforce_fail_closed_security(self) -> Settings:
        if not self.auth_enabled:
            raise ValueError("Authentication must remain enabled (fail-closed policy).")
        origins = self.cors_origins
        if self.cors_allow_credentials and "*" in origins:
            raise ValueError("CORS origin '*' is forbidden when credentials are allowed.")
        if self.environment in {"staging", "production"}:
            if "*" in origins:
                raise ValueError("Wildcard CORS origin '*' is forbidden in staging/production.")
            if self.is_sqlite:
                raise ValueError("SQLite is not permitted in staging/production; use PostgreSQL.")
            if self.enable_docs:
                raise ValueError("Interactive API docs must be disabled in staging/production.")
        for origin in origins:
            parsed = urlparse(origin)
            has_disallowed_parts = (
                parsed.username is not None
                or parsed.password is not None
                or bool(parsed.path)
                or bool(parsed.params)
                or bool(parsed.query)
                or bool(parsed.fragment)
            )
            hostname = parsed.hostname
            if has_disallowed_parts or not hostname or "*" in hostname:
                raise ValueError(f"Invalid CORS origin {origin!r}.")
            is_https = parsed.scheme == "https"
            is_dev_localhost = (
                self.environment not in {"staging", "production"}
                and parsed.scheme == "http"
                and hostname == "localhost"
            )
            if not (is_https or is_dev_localhost):
                raise ValueError(
                    f"CORS origin must use https:// (or http://localhost in dev), got {origin!r}."
                )
        if self.github_oauth_redirect_uri is not None:
            parsed_redirect = urlparse(self.github_oauth_redirect_uri)
            redirect_host = parsed_redirect.hostname
            has_bad_redirect = (
                parsed_redirect.username is not None
                or parsed_redirect.password is not None
                or bool(parsed_redirect.fragment)
                or not redirect_host
                or "*" in redirect_host
            )
            is_redirect_https = parsed_redirect.scheme == "https"
            is_redirect_dev_http = (
                self.environment not in {"staging", "production"}
                and parsed_redirect.scheme == "http"
                and redirect_host in {"localhost", "127.0.0.1"}
            )
            if has_bad_redirect or not (is_redirect_https or is_redirect_dev_http):
                raise ValueError(
                    "PRIVWARD_GITHUB_OAUTH_REDIRECT_URI must use https:// "
                    "(or http://localhost in dev)."
                )
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached runtime settings instance."""
    return Settings()
