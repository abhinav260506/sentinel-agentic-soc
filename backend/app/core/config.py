from typing import List, Union
from pydantic import AnyHttpUrl, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
import json
import os


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    # General Project Info
    PROJECT_NAME: str = "Agentic AI for Autonomous Threat Detection"
    API_V1_STR: str = "/api/v1"
    ENVIRONMENT: str = "development"
    DEBUG: bool = False

    # Security & JWT Tokens
    SECRET_KEY: str = "threat-detection-soc-super-secret-key-change-in-production-min32chars!"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24  # 24 hours for development ease
    ALGORITHM: str = "HS256"

    # Database
    # Defaults to PostgreSQL, but can fallback to SQLite if needed
    DATABASE_URL: str = os.getenv(
        "DATABASE_URL",
        "sqlite:///./threat_detect.db"
    )

    # CORS
    BACKEND_CORS_ORIGINS: Union[List[str], str] = [
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://localhost:8000",
        "http://127.0.0.1:8000",
    ]

    @field_validator("BACKEND_CORS_ORIGINS", mode="before")
    @classmethod
    def assemble_cors_origins(cls, v: Union[str, List[str]]) -> List[str]:
        if isinstance(v, str) and not v.startswith("["):
            return [i.strip() for i in v.split(",")]
        elif isinstance(v, str) and v.startswith("["):
            try:
                return json.loads(v)
            except Exception:
                return ["*"]
        elif isinstance(v, list):
            return v
        return ["*"]

    # Rate Limiting
    RATE_LIMIT_PER_MINUTE: int = 120

    # Provider Options
    LLM_PROVIDER: str = "gemini"
    GEMINI_API_KEY: str = ""
    OLLAMA_BASE_URL: str = "http://localhost:11434"
    OLLAMA_MODEL: str = "llama3:8b"

    THREAT_INTEL_PROVIDER: str = "local"
    VIRUSTOTAL_API_KEY: str = ""
    OTX_API_KEY: str = ""

    RESPONSE_PROVIDER: str = "mock"


settings = Settings()
