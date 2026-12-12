from pathlib import Path
from pydantic_settings import BaseSettings


BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    APP_NAME: str = "CYBER SENTINEL AI"
    APP_TITLE: str = "AI-Powered Real-Time Cybersecurity Threat Detection and Prevention System"
    VERSION: str = "2.4.0"
    SECRET_KEY: str = "cyber-sentinel-dev-secret-change-in-production-2026"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 720
    MONGODB_URI: str = "mongodb://localhost:27017"
    MONGODB_DB: str = "cyber_sentinel_ai"
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173,https://cyber-sentinel-ai-platform.vercel.app,https://cyber-sentinel-ai-platform-veeranagulan-bits-projects.vercel.app"
    DATA_DIR: Path = BASE_DIR / "data"
    MODEL_DIR: Path = Path(__file__).resolve().parent / "models"
    LLM_API_KEY: str = ""
    EXTERNAL_THREAT_INTEL_API_KEY: str = ""
    ABUSEIPDB_API_KEY: str = ""

    class Config:
        env_file = str(BASE_DIR / ".env")
        extra = "ignore"


settings = Settings()
settings.DATA_DIR.mkdir(parents=True, exist_ok=True)
settings.MODEL_DIR.mkdir(parents=True, exist_ok=True)
