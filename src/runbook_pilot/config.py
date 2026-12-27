"""Runtime settings and configuration for RunbookPilot."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables (RUNBOOKPILOT_*)."""

    model_config = SettingsConfigDict(
        env_prefix="RUNBOOKPILOT_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        populate_by_name=True,
    )

    # Execution mode
    mode: Literal["replay", "live"] = "replay"
    llm_provider: Literal["replay", "gemini", "openai", "anthropic", "ollama"] = "replay"
    llm_model: str = "gemini-2.5-flash"

    # Optional provider credentials (kept as SecretStr so they never print raw)
    gemini_api_key: SecretStr | None = Field(default=None, validation_alias="GEMINI_API_KEY")
    openai_api_key: SecretStr | None = Field(default=None, validation_alias="OPENAI_API_KEY")
    anthropic_api_key: SecretStr | None = Field(default=None, validation_alias="ANTHROPIC_API_KEY")
    ollama_base_url: str = Field(
        default="http://127.0.0.1:11434",
        validation_alias="OLLAMA_BASE_URL",
    )

    # Security & HITL defaults (read-only by default!)
    enable_writes: bool = False
    bind_host: str = "127.0.0.1"
    api_port: int = Field(default=8080, ge=1, le=65535)
    mcp_port: int = Field(default=8081, ge=1, le=65535)
    mcp_bearer_token: SecretStr | None = None
    allowed_origins: list[str] = Field(
        default_factory=lambda: [
            "http://127.0.0.1:5173",
            "http://localhost:5173",
            "http://127.0.0.1:8080",
            "http://localhost:8080",
        ]
    )
    enable_presidio_ner: bool = False

    # Optional v0.5 connectors & v1.0 prod profiles (all safe zero-key defaults)
    github_token: SecretStr | None = Field(default=None, validation_alias="GITHUB_TOKEN")
    local_logs_dir: Path = Path("data/local_logs")
    loki_base_url: str | None = None
    prometheus_base_url: str | None = None
    observability_allowed_hosts: list[str] = Field(default_factory=list)
    slack_signing_secret: SecretStr | None = Field(
        default=None,
        validation_alias="SLACK_SIGNING_SECRET",
    )
    telegram_webhook_secret: SecretStr | None = Field(
        default=None,
        validation_alias="TELEGRAM_WEBHOOK_SECRET",
    )
    postgres_dsn: SecretStr | None = None

    # Hard budget guardrails per triage run
    max_graph_steps: int = Field(default=12, ge=3, le=50)
    max_tool_calls: int = Field(default=8, ge=1, le=30)
    max_tokens_total: int = Field(default=32_000, ge=1_000, le=200_000)
    max_cost_usd: float = Field(default=0.25, gt=0.0, le=5.0)
    max_wall_seconds: float = Field(default=90.0, gt=1.0, le=600.0)
    tool_timeout_seconds: float = Field(default=5.0, gt=0.1, le=60.0)
    max_tool_payload_bytes: int = Field(default=32_768, ge=1_024, le=131_072)
    max_log_lines_per_call: int = Field(default=50, ge=1, le=200)

    # Storage & RAG paths
    data_dir: Path = Path("data")
    runbooks_dir: Path = Path("data/runbooks")
    proposals_dir: Path = Path("data/runbook_proposals")
    policies_path: Path = Path("policies/org_blueprints.yaml")
    sqlite_path: Path = Path("data/runbook_pilot.db")
    checkpoint_sqlite_path: Path = Path("data/checkpoints.db")

    # Embeddings (fastembed ONNX cached in CI; deterministic offline fallback supported)
    embedder_backend: Literal["fastembed", "hash"] = "fastembed"
    embedder_model: str = "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"
    fastembed_cache_dir: Path = Path(".fastembed_cache")
    runbook_default_ttl_days: int = Field(default=90, ge=1, le=3650)

    @field_validator("bind_host")
    @classmethod
    def _validate_bind_host(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("bind_host must not be empty")
        return cleaned


def load_settings() -> Settings:
    """Return a fresh Settings instance."""
    return Settings()
