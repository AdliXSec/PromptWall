from pathlib import Path

from pydantic import Field, field_validator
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
    app_commit: str = ""  # set by the Docker build; tells which version a server is running
    host: str = "0.0.0.0"
    port: int = 8000

    patterns_dir: Path = DEFAULT_PATTERNS_DIR
    # Where taught patterns are stored. Empty = <patterns_dir>/learned_patterns.jsonl.
    learned_patterns_file: Path | None = None
    eval_dir: Path = DEFAULT_EVAL_DIR

    # --- Multilingual semantic detection --------------------------------------------------
    # A local multilingual sentence-embedding model (ONNX on CPU, ~240 MB, ~400 MB RAM) that
    # catches attacks written in any language. Prompts never leave the server.
    semantic_enabled: bool = True
    semantic_model: str = "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"
    semantic_model_dir: Path = BASE_DIR / "models"
    semantic_anchors_dir: Path = BASE_DIR / "data" / "semantic"
    # Download the model on first start when it is not in SEMANTIC_MODEL_DIR (the Docker image
    # ships it, so production needs no internet access).
    semantic_allow_download: bool = True
    semantic_threads: int = 4
    # --- Trained intent model -------------------------------------------------------------
    # Our own attack/harmless classifier (ml/README.md), read from local files. Missing files turn
    # the layer off with a warning; everything else keeps working.
    intent_enabled: bool = True
    intent_model_dir: Path = BASE_DIR / "models" / "intent-v3"
    # Block from this score up. Chosen on the exams in ml/HASIL_UJI_V3.md.
    intent_threshold: float = Field(default=0.98, ge=0.5, le=1.0)
    # At or below this score the model overrules a block that only the semantic layer wants. 0 = never.
    intent_veto_below: float = Field(default=0.05, ge=0.0, le=0.5)
    intent_threads: int = 4
    # Long texts are read in parts of ~200 words, up to this many (~0.7 s per part on a laptop CPU).
    intent_max_windows: int = Field(default=8, ge=1, le=100)
    # PostgreSQL connection URL (postgresql://user:pass@host:5432/db). Empty = SQLite at
    # DATABASE_PATH, which suits local development and single-machine installs.
    database_url: str = ""
    database_path: Path = BASE_DIR / "promptwall.db"

    # --- Access control -------------------------------------------------------------------
    # Protects management endpoints (patterns, policy, logs, stats, evaluation, telemetry).
    # Empty means open access, which is only acceptable for local development.
    admin_api_key: str = ""
    # Keys accepted in `X-PromptWall-Key` for /api/v1/analyze* and the proxy. Empty = no client auth.
    client_api_keys: Annotated[list[str], NoDecode] = []
    cors_origins: Annotated[list[str], NoDecode] = ["http://localhost:5173", "http://127.0.0.1:5173"]

    # --- Hosted (multi-tenant) mode ---------------------------------------------------------
    # false: one workspace ("default"), keys come from ADMIN_API_KEY / CLIENT_API_KEYS (self-host).
    # true:  every customer gets an isolated workspace with its own keys, policy, logs and learned
    #        patterns; ADMIN_API_KEY becomes the platform operator key.
    multi_tenant: bool = False
    signup_enabled: bool = True
    # Public, unauthenticated "try it" endpoint (nothing is logged). Default: on in hosted mode.
    public_playground: bool | None = None
    # Per-tenant directory for learned patterns. Empty = <database dir>/tenants
    tenant_data_dir: Path | None = None
    rate_limit_per_minute: int = 120  # per workspace, analysis + proxy
    public_rate_limit_per_minute: int = 20  # per IP, playground
    signup_rate_limit_per_hour: int = 5  # per IP
    evaluations_per_minute: int = 3  # per workspace; one evaluation checks hundreds of texts
    public_max_prompt_chars: int = 4000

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

    @field_validator("learned_patterns_file", "tenant_data_dir", "public_playground", mode="before")
    @classmethod
    def _empty_is_none(cls, value: object) -> object:
        return None if value in ("", None) else value

    @field_validator("patterns_dir", "eval_dir", "database_path", "learned_patterns_file", "tenant_data_dir", "semantic_model_dir", "semantic_anchors_dir", "intent_model_dir", mode="after")
    @classmethod
    def _resolve_relative_to_backend(cls, value: Path | None) -> Path | None:
        if value is None:
            return None
        # Relative paths in .env are relative to backend/, not to the process working directory.
        return value if value.is_absolute() else (BASE_DIR / value).resolve()

    @field_validator("upstream_mode")
    @classmethod
    def _check_mode(cls, value: str) -> str:
        value = value.strip().lower()
        if value not in {"openai", "mock"}:
            raise ValueError("UPSTREAM_MODE must be 'openai' or 'mock'")
        return value


    @property
    def playground_enabled(self) -> bool:
        return self.multi_tenant if self.public_playground is None else self.public_playground

    @property
    def tenant_dir(self) -> Path:
        return self.tenant_data_dir or (self.database_path.parent / "tenants")


settings = Settings()
