"""Application configuration loaded from environment variables.

Import the module-level ``settings`` singleton wherever settings are needed:

    from intriqo.config import settings
"""

from __future__ import annotations

import ipaddress
import re
from functools import lru_cache
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, ValidationError, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsError
from sqlalchemy.engine import make_url


class Settings(BaseSettings):
    """Top-level settings for the Intriqo control plane.

    All values are read from environment variables (case-insensitive).
    Provide a .env file for local development.
    """

    # ── Application ──────────────────────────────────────────────────────────
    app_name: str = "Intriqo Control Plane"
    app_env: Literal["development", "test", "production"] = "development"
    debug: bool = False

    # ── Database ─────────────────────────────────────────────────────────────
    # asyncpg driver for async SQLAlchemy; use psycopg2 URL for Alembic sync migrations
    database_url: str = Field(
        default="postgresql+asyncpg://intriqo:intriqo_dev@localhost:5432/intriqo",
        repr=False,
        exclude=True,
    )
    database_transport: Literal["local", "verify-full"] = "local"
    database_ca_file: str | None = None
    database_socket_dir: str | None = None

    @field_validator("database_ca_file", mode="before")
    @classmethod
    def empty_ca_is_default_trust(cls, value):
        return value or None

    runtime_database_user: str | None = None

    # Synchronous URL used by Alembic's env.py (psycopg2 / plain psycopg)
    @property
    def sync_database_url(self) -> str:
        """Return a synchronous database URL for Alembic by swapping the driver."""
        url = make_url(self.database_url).set(drivername="postgresql+psycopg2")
        if self.database_transport == "verify-full":
            query = {"sslmode": "verify-full"}
            if self.database_ca_file:
                query["sslrootcert"] = self.database_ca_file
            url = url.update_query_dict(query)
        elif "sslmode" not in url.query:
            url = url.update_query_dict({"sslmode": "disable"})
        if self.database_socket_dir:
            url = url.update_query_dict({"host": self.database_socket_dir})
        return url.render_as_string(hide_password=False)

    # ── JWT / Auth ───────────────────────────────────────────────────────────
    jwt_secret_key: str = Field(default="CHANGE_ME_IN_PRODUCTION", repr=False, exclude=True)
    jwt_algorithm: Literal["HS256"] = "HS256"
    jwt_issuer: str = "intriqo-control-plane"
    jwt_audience: str = "intriqo-api"
    service_token_expire_minutes: int = Field(default=15, ge=1, le=60)
    public_registration: bool = False
    self_hosted_origin: str | None = None
    setup_token: SecretStr | None = None
    api_transport: Literal["loopback"] = "loopback"
    trusted_hosts: list[str] = ["localhost", "127.0.0.1", "[::1]"]
    trusted_proxy_ips: list[str] = []
    request_body_max_bytes: int = Field(default=2_097_152, ge=65536, le=16_777_216)
    event_details_max_bytes: int = Field(default=65536, ge=1024, le=262144)
    request_rate_per_minute: int = Field(default=600, ge=10, le=10000)
    request_concurrency: int = Field(default=64, ge=1, le=256)
    request_body_timeout_seconds: float = Field(default=10, ge=1, le=60)
    jwt_access_token_expire_minutes: int = Field(default=30, ge=1, le=60)

    # ── Transactional email / account recovery ────────────────────────────────
    # These values are server-side only.  In local development, an absent API
    # key makes email delivery a no-op so tests and the local API stay usable.
    resend_api_key: SecretStr | None = None
    resend_from_email: str = "Intriqo Security <no-reply@example.com>"
    frontend_base_url: str = "http://localhost:5173"
    email_verification_token_expire_minutes: int = 60
    password_reset_token_expire_minutes: int = 30
    require_email_verification: bool = True

    @field_validator("frontend_base_url")
    @classmethod
    def validate_frontend_base_url(cls, value: str) -> str:
        parts = urlsplit(value)
        if (
            parts.scheme not in {"http", "https"}
            or not parts.hostname
            or parts.username
            or parts.password
            or parts.query
            or parts.fragment
        ):
            raise ValueError(
                "FRONTEND_BASE_URL must be an HTTP(S) URL without credentials, query, or fragment"
            )
        return value.rstrip("/")

    @field_validator("email_verification_token_expire_minutes")
    @classmethod
    def validate_verification_expiry(cls, value: int) -> int:
        if not 1 <= value <= 1440:
            raise ValueError("EMAIL_VERIFICATION_TOKEN_EXPIRE_MINUTES must be between 1 and 1440")
        return value

    @field_validator("password_reset_token_expire_minutes")
    @classmethod
    def validate_reset_expiry(cls, value: int) -> int:
        if not 1 <= value <= 60:
            raise ValueError("PASSWORD_RESET_TOKEN_EXPIRE_MINUTES must be between 1 and 60")
        return value

    # ── Engine client ────────────────────────────────────────────────────────
    engine_event_endpoint: str = "http://localhost:8080/events"

    # ── Agents ───────────────────────────────────────────────────────────────
    agent_service_url: str = "http://localhost:8001"
    agent_task_lease_seconds: int = 300
    policy_evaluate_on_submission: bool = True
    sandbox_execution_enabled: bool = False
    response_agent_actors: list[str] = []
    correlation_agent_actors: list[str] = []
    threat_intel_agent_actors: list[str] = []
    investigation_agent_actors: list[str] = ["investigation-agent-local"]
    ml_classification_actors: list[str] = []
    ml_anomaly_ingestion_actors: list[str] = []
    event_ingestion_actors: list[str] = ["ids-engine-local"]

    # ── Deterministic investigation dispatch ─────────────────────────────────
    # Only explicitly trusted event-ingestion identities may cause a
    # deterministic correlation to enqueue an investigation task. The local
    # engine identity is the safe default. Ingestion enrollment and automatic
    # task dispatch are independent checks; workers receive neither by default.
    auto_create_investigation_tasks: bool = True
    auto_specialist_workflow: bool = False
    workflow_max_attempts: int = Field(default=3, ge=1, le=5)
    workflow_reconcile_seconds: float = Field(default=5.0, ge=0.1, le=300)
    trusted_event_ingestion_actors: list[str] = ["ids-engine-local"]

    @field_validator("trusted_event_ingestion_actors")
    @classmethod
    def normalize_trusted_event_ingestion_actors(cls, value: list[str]) -> list[str]:
        return [actor.strip() for actor in value if actor.strip()]

    @field_validator("agent_task_lease_seconds")
    @classmethod
    def validate_agent_task_lease_seconds(cls, value: int) -> int:
        if not 1 <= value <= 86400:
            raise ValueError("AGENT_TASK_LEASE_SECONDS must be between 1 and 86400")
        return value

    # ── CORS ─────────────────────────────────────────────────────────────────
    cors_allow_origins: list[str] = ["http://localhost:5173"]  # Vite dev server

    @model_validator(mode="after")
    def security_contract(self):
        if self.database_socket_dir and (
            self.database_transport != "local"
            or not self.database_socket_dir.startswith("/")
            or make_url(self.database_url).host not in {"localhost", "127.0.0.1", "::1"}
        ):
            raise ValueError("DATABASE_SOCKET_DIR requires a local PostgreSQL URL and an absolute path")
        if self.self_hosted_origin:
            origin = urlsplit(self.self_hosted_origin)
            secret = self.setup_token.get_secret_value() if self.setup_token else ""
            if (
                self.app_env != "production"
                or self.cors_allow_origins
                or self.self_hosted_origin != f"{origin.scheme}://{origin.netloc}"
                or origin.hostname not in self.trusted_hosts
                or origin.username is not None
                or origin.password is not None
                or origin.scheme not in {"http", "https"}
                or (origin.scheme == "http" and origin.hostname not in {"localhost", "127.0.0.1"})
                or not re.fullmatch(r"[A-Za-z0-9_-]{43,128}", secret)
                or len(set(secret)) < 16
            ):
                raise ValueError("Invalid self-hosted origin or setup configuration")
        if self.app_env != "production":
            return self
        invalid = []
        # Format is an operator generation contract, not an entropy measurement.
        if (
            not re.fullmatch(r"[A-Za-z0-9_-]{43,128}", self.jwt_secret_key)
            or len(set(self.jwt_secret_key)) < 16
            or any(
                x in self.jwt_secret_key.lower()
                for x in ("change_me", "development", "intriqo_dev", "placeholder")
            )
        ):
            invalid.append("jwt_secret_key")
        url = None
        try:
            url = make_url(self.database_url)
            local = url.host == "localhost" or ipaddress.ip_address(url.host or "").is_loopback
        except ValueError:
            if url is None:
                invalid.append("database_url")
            local = False
        except Exception:
            invalid.append("database_url")
            url = None
            local = False
        if url is not None:
            if (
                url.drivername != "postgresql+asyncpg"
                or not url.database
                or not url.username
                or url.query
            ):
                invalid.append("database_url")
            if (
                not self.runtime_database_user
                or url.username != self.runtime_database_user
                or url.username in {"postgres", "intriqo"}
            ):
                invalid.append("runtime_database_user")
            if url.password in {"intriqo_dev", "postgres", "password", "changeme"}:
                invalid.append("database_url")
        if self.database_transport == "local" and not local:
            invalid.append("database_transport")
        if self.database_transport == "verify-full" and self.database_ca_file is not None:
            from pathlib import Path

            if not Path(self.database_ca_file).is_file():
                invalid.append("database_ca_file")
        if self.debug or self.public_registration or not self.policy_evaluate_on_submission:
            invalid.append("debug/public_registration/policy_evaluate_on_submission")
        if not self.jwt_issuer.strip() or not self.jwt_audience.strip():
            invalid.append("jwt_issuer/jwt_audience")
        for origin in self.cors_allow_origins:
            parts = urlsplit(origin)
            if (
                parts.scheme not in {"http", "https"}
                or not parts.hostname
                or parts.username
                or parts.password
                or parts.path
                or parts.query
                or parts.fragment
                or "*" in origin
                or (
                    parts.scheme == "http"
                    and parts.hostname not in {"localhost", "127.0.0.1", "::1"}
                )
            ):
                invalid.append("cors_allow_origins")
        if not self.trusted_hosts or any("*" in host or "/" in host for host in self.trusted_hosts):
            invalid.append("trusted_hosts")
        # The application ignores forwarding headers; proxy interpretation is deferred.
        if self.trusted_proxy_ips:
            invalid.append("trusted_proxy_ips")
        groups = [
            self.investigation_agent_actors,
            self.threat_intel_agent_actors,
            self.correlation_agent_actors,
            self.response_agent_actors,
            self.event_ingestion_actors,
        ]
        actors = [a for group in groups for a in group]
        if len(actors) != len(set(actors)) or any(
            not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", a) or a.endswith("-local") for a in actors
        ):
            invalid.append("service_enrollment")
        if not set(self.ml_classification_actors) <= (
            set(self.event_ingestion_actors) - set(self.trusted_event_ingestion_actors)
        ):
            invalid.append("ml_classification_actors")
        if not set(self.ml_anomaly_ingestion_actors) <= (
            set(self.event_ingestion_actors)
            - set(self.trusted_event_ingestion_actors)
            - set(self.ml_classification_actors)
        ):
            invalid.append("ml_anomaly_ingestion_actors")
        if not set(self.trusted_event_ingestion_actors) <= set(self.event_ingestion_actors):
            invalid.append("trusted_event_ingestion_actors")
        if self.auto_specialist_workflow and (
            not all(groups)
            or not self.auto_create_investigation_tasks
            or not self.trusted_event_ingestion_actors
        ):
            invalid.append("auto_specialist_workflow")
        if invalid:
            raise ValueError(
                "Invalid production configuration fields: " + ", ".join(sorted(set(invalid)))
            )
        return self

    model_config = {
        "env_file": ".env",
        "env_file_encoding": "utf-8",
        "extra": "ignore",
        "hide_input_in_errors": True,
    }


@lru_cache
def get_settings() -> Settings:
    """Return the cached Settings singleton."""
    try:
        return Settings()
    except SettingsError:
        raise RuntimeError("Invalid configuration environment encoding") from None
    except ValidationError as exc:
        fields = sorted(
            {".".join(map(str, e["loc"])) or "production_security_contract" for e in exc.errors()}
        )
        for error in exc.errors():
            if not error["loc"] and "Invalid production configuration fields:" in error["msg"]:
                fields.append(
                    error["msg"].split("Invalid production configuration fields:", 1)[1].strip()
                )
        raise RuntimeError("Invalid configuration fields: " + ", ".join(fields)) from None


# Convenience singleton — prefer get_settings() in FastAPI dependencies
# so it remains testable/overridable.
settings = get_settings()
