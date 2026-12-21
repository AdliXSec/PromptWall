from pathlib import Path

from pydantic import field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict
from typing_extensions import Annotated

BASE_DIR = Path(__file__).resolve().parents[1]
DEFAULT_PATTERNS_DIR = BASE_DIR / "data" / "patterns"
DEFAULT_EVAL_DIR = BASE_DIR / "data" / "eval"


def _split_csv(value: object) -> object:
    if isinstance(value, str):
        return [item.strip() for item in value.split(",") if item.strip()]
    return value


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=BASE_DIR / ".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "PromptWall"
    app_env: str = "development"
    host: str = "0.0.0.0"
    port: int = 8000

    patterns_dir: Path = DEFAULT_PATTERNS_DIR
    eval_dir: Path = DEFAULT_EVAL_DIR
    database_path: Path = BASE_DIR / "promptwall.db"

    # --- Access control -------------------------------------------------------------------
    # Protects management endpoints (patterns, policy, logs, stats, evaluation, telemetry).
    # Empty means open access, which is only acceptable for local development.
    admin_api_key: str = ""
    # Keys accepted in `X-PromptWall-Key` for /api/v1/analyze* and the proxy. Empty = no client auth.
    client_api_keys: Annotated[list[str], NoDecode] = []
    cors_origins: Annotated[list[str], NoDecode] = ["http://localhost:5173", "http://127.0.0.1:5173"]

    # --- Privacy ----------------------------------------------------------------------------
    # By default only the PII-redacted prompt is stored in audit logs.
    log_raw_prompts: bool = False
    max_prompt_chars: int = 100_000

    # --- Upstream LLM (proxy mode) ------------------------------------------------------------
    # openai = any OpenAI-compatible API (OpenAI, Groq, Gemini's OpenAI endpoint, vLLM, Ollama...)
    # mock   = local echo responder for development without an API key
    upstream_mode: str = "mock"
    upstream_base_url: str = "https://api.openai.com/v1"
    upstream_api_key: str = ""
    upstream_default_model: str = "gpt-4o-mini"
    upstream_timeout_seconds: float = 60.0

    # --- Initial firewall policy (used until a policy is saved through the API) ---------------
    default_action_mode: str = "BLOCK"
    default_risk_threshold: int = 60
    auto_learn_threshold: int = 88

    @field_validator("client_api_keys", "cors_origins", mode="before")
    @classmethod
    def _csv(cls, value: object) -> object:
        return _split_csv(value)

    @field_validator("patterns_dir", "eval_dir", "database_path", mode="after")
    @classmethod
    def _resolve_relative_to_backend(cls, value: Path) -> Path:
        # Relative paths in .env are relative to backend/, not to the process working directory.
        return value if value.is_absolute() else (BASE_DIR / value).resolve()

    @field_validator("upstream_mode")
    @classmethod
    def _check_mode(cls, value: str) -> str:
        value = value.strip().lower()
        if value not in {"openai", "mock"}:
            raise ValueError("UPSTREAM_MODE must be 'openai' or 'mock'")
        return value


settings = Settings()
