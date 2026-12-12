"""Application settings, read from environment variables (never from code)."""

import os
from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    env: Literal["development", "test", "production"] = "development"

    # Connection string for the database owner role. Migrations run as this role;
    # at runtime every connection drops to `app_db_role`, which is subject to
    # row-level security.
    database_url: str = Field(..., description="postgresql+psycopg://user:pass@host/db")
    app_db_role: str = "shipgate_app"

    # Signs session tokens. Must be long and random; generate with
    # `python -c "import secrets; print(secrets.token_urlsafe(48))"`.
    secret_key: str = Field(..., min_length=32)
    session_hours: int = 12

    # Hosts the app may be served on, comma separated. "*" only outside production.
    allowed_hosts: str = "localhost,127.0.0.1,testserver"

    # Login and sign-up attempts allowed per client IP per minute.
    auth_rate_limit_per_minute: int = 10

    # Scanning
    run_worker: bool = True  # run scan workers inside the web process
    worker_threads: int = 2
    scan_timeout_minutes: int = 20  # the AI agent can take up to about 10 minutes
    github_token: str | None = None  # optional: private repos and higher API limits
    osv_enabled: bool = True  # check dependencies against the OSV vulnerability database
    live_checks_enabled: bool = True
    public_base_url: str = "http://localhost:8000"  # used in CI instructions shown to users

    # AI agent. Off until GEMINI_API_KEY or ANTHROPIC_API_KEY is set in the host's
    # environment. With both set, AGENT_PROVIDER picks (auto prefers Anthropic).
    anthropic_api_key: str | None = None
    gemini_api_key: str | None = None
    agent_provider: Literal["auto", "anthropic", "gemini"] = "auto"
    agent_enabled: bool = True
    agent_model: str = "claude-opus-5-5"  # used with Anthropic
    gemini_model: str = "gemini-3.5-flash-lite"  # used with Gemini; others are tried after it
    agent_effort: Literal["low", "medium", "high", "xhigh", "max"] = "high"
    agent_max_findings: int = 30
    agent_max_turns: int = 40
    agent_time_budget_seconds: int = 300  # triage; feature mapping and fixes add up to 5.5 min

    # Fixes. With the queue on, the scan finishes without writing fixes; the AI agent then
    # writes them in the background, most important first, and they appear in the report
    # as each is ready. "Generate fix" on any finding adds it to the front of the queue.
    fix_queue_enabled: bool = True
    fix_budget_per_scan: int = 5  # automatic AI fix runs per scan (a group of alike issues is one)
    fix_requests_per_user_per_day: int = 50  # "Generate fix" runs one person can start
    fix_group_max: int = 5  # alike issues fixed together in one AI run and one patch
    fix_time_budget_seconds: int = 180
    fix_job_timeout_minutes: int = 10

    @field_validator("database_url")
    @classmethod
    def _normalise_driver(cls, v: str) -> str:
        # Pasted values often carry the dashboard's wrapping: whitespace, quotes or
        # a leading `psql` command (Neon's "psql" snippet). Keep only the URL.
        v = v.strip()
        if v.startswith("psql "):
            v = v[5:].strip()
        v = v.strip("'\"").strip()
        # Hosting providers hand out postgres:// or postgresql:// URLs.
        for prefix in ("postgres://", "postgresql://"):
            if v.startswith(prefix):
                return "postgresql+psycopg://" + v[len(prefix) :]
        return v

    @field_validator("app_db_role")
    @classmethod
    def _safe_role_name(cls, v: str) -> str:
        # Used in a SET ROLE statement, so allow only a plain identifier.
        if not v.replace("_", "").isalnum() or not v[0].isalpha():
            raise ValueError("app_db_role must be a simple identifier")
        return v

    @property
    def is_production(self) -> bool:
        return self.env == "production"

    @property
    def allowed_host_list(self) -> list[str]:
        hosts = [h.strip() for h in self.allowed_hosts.split(",") if h.strip()]
        # In-container health checks (Docker, Render) arrive as localhost; Render also
        # tells the app its public hostname, so it needs no manual ALLOWED_HOSTS.
        hosts += ["localhost", "127.0.0.1"]
        if os.environ.get("RENDER_EXTERNAL_HOSTNAME"):
            hosts.append(os.environ["RENDER_EXTERNAL_HOSTNAME"])
        if self.is_production and "*" in hosts:
            raise ValueError("ALLOWED_HOSTS may not contain '*' in production")
        return list(dict.fromkeys(hosts))

    @property
    def base_url(self) -> str:
        """Public URL of this deployment (Render provides it when not configured)."""
        if "public_base_url" not in self.model_fields_set and os.environ.get("RENDER_EXTERNAL_URL"):
            return os.environ["RENDER_EXTERNAL_URL"]
        return self.public_base_url


@lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
