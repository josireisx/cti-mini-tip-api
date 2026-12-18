"""Application configuration loaded from environment variables (.env)."""

from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Centralized settings for the CTI Triage API and LangGraph agent."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    vt_api_key: str = Field(default="", alias="VT_API_KEY")
    google_api_key: str = Field(default="", alias="GOOGLE_API_KEY")
    gemini_model: str = Field(default="gemini-3.5-flash-lite", alias="GEMINI_MODEL")
    database_path: str = Field(default="data/cti_triage.db", alias="DATABASE_PATH")
    vt_timeout_seconds: float = Field(default=30.0, alias="VT_TIMEOUT_SECONDS")
    log_level: str = Field(default="INFO", alias="LOG_LEVEL")
    # Vazia: a API fica aberta, como no uso local. Preenchida: POST exige o cabeçalho X-API-Key.
    api_access_key: str = Field(default="", alias="API_ACCESS_KEY")
    # Site que usa esta API (porta de entrada do usuário); usado no botão "Nova análise" dos relatórios
    site_url: str = Field(default="https://cti-mini-tip.streamlit.app", alias="SITE_URL")

    @property
    def resolved_database_path(self) -> Path:
        return Path(self.database_path)


@lru_cache
def get_settings() -> Settings:
    """Return cached settings instance."""
    return Settings()
