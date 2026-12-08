"""Application configuration loaded from environment variables."""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings for AI DevSecOps & PR Reviewer."""

    model_config = SettingsConfigDict(
        env_file=(".env", "../../.env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "AegisDevSecOps PR Reviewer"
    app_env: str = "dev"
    debug: bool = True

    database_url: str = "sqlite+aiosqlite:///./devsecops.db"
    redis_url: str = ""

    github_webhook_secret: str = "dev_webhook_secret_change_me"
    github_token: str = ""
    github_client_id: str = ""
    github_client_secret: str = ""
    github_oauth_redirect_uri: str = "http://localhost:8002/api/v1/auth/github/callback"
    jwt_secret: str = "devsecops_jwt_secret_change_in_prod"
    frontend_url: str = "http://localhost:3002"

    aegisgate_base_url: str = "http://localhost:8000/v1"
    aegisgate_api_key: str = ""
    aegisgate_model: str = "auto"
    ai_max_findings_per_pr: int = 8

    scan_workspace_dir: str = "./tmp_scans"
    scan_timeout_seconds: int = 90

    cors_origins: list[str] = [
        "http://localhost:3002",
        "http://127.0.0.1:3002",
        "http://localhost:3000",
    ]


@lru_cache
def get_settings() -> Settings:
    """Return cached settings singleton."""
    return Settings()
