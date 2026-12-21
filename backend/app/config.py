from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parents[1]
DEFAULT_PATTERNS_DIR = BASE_DIR / "data" / "patterns"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "PromptWall"
    app_env: str = "development"
    host: str = "0.0.0.0"
    port: int = 8000

    patterns_dir: Path = DEFAULT_PATTERNS_DIR
    database_url: str = f"sqlite:///{BASE_DIR / 'promptwall.db'}"

    upstream_mode: str = "sandbox"
    upstream_base_url: str = "https://api.openai.com/v1"
    upstream_api_key: str = ""
    upstream_default_model: str = "gpt-4o-mini"

    default_action_mode: str = "BLOCK"
    default_risk_threshold: int = 60
    auto_learn_threshold: int = 88


settings = Settings()
