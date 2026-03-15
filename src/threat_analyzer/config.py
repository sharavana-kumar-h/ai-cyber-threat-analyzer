from __future__ import annotations

import os
from dataclasses import dataclass

from dotenv import load_dotenv


load_dotenv()


@dataclass(slots=True)
class Settings:
    openai_api_key: str = os.getenv("OPENAI_API_KEY", "")
    openai_model: str = os.getenv("OPENAI_MODEL", "gpt-5.4")
    openai_fast_model: str = os.getenv("OPENAI_FAST_MODEL", "gpt-5-mini")
    reasoning_effort: str = os.getenv("OPENAI_REASONING_EFFORT", "medium")
    max_evidence_items: int = int(os.getenv("THREAT_ANALYZER_MAX_EVIDENCE_ITEMS", "6"))
    api_token: str = os.getenv("THREAT_ANALYZER_API_TOKEN", "")
    database_url: str = os.getenv("DATABASE_URL", "")
    db_path: str = os.getenv("THREAT_ANALYZER_DB_PATH", "data/threat_analyzer.db")
    require_auth: bool = os.getenv("THREAT_ANALYZER_REQUIRE_AUTH", "false").lower() == "true"
    admin_username: str = os.getenv("THREAT_ANALYZER_ADMIN_USERNAME", "admin")
    admin_password: str = os.getenv("THREAT_ANALYZER_ADMIN_PASSWORD", "change-me-now")
    admin_full_name: str = os.getenv("THREAT_ANALYZER_ADMIN_FULL_NAME", "Platform Admin")
    jwt_secret: str = os.getenv("THREAT_ANALYZER_JWT_SECRET", "replace-this-secret")
    jwt_expire_minutes: int = int(os.getenv("THREAT_ANALYZER_JWT_EXPIRE_MINUTES", "480"))
    cors_origins_raw: str = os.getenv(
        "THREAT_ANALYZER_CORS_ORIGINS",
        "http://localhost:5173,http://localhost:8000",
    )
    csp_connect_src: str = os.getenv("THREAT_ANALYZER_CSP_CONNECT_SRC", "'self' http: https:")

    @property
    def cors_origins(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins_raw.split(",") if origin.strip()]


settings = Settings()
