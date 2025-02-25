"""
config.py — Application-wide settings loaded from environment / .env
"""
from pydantic_settings import BaseSettings
from pydantic import AnyHttpUrl, field_validator
from typing import List
import os


class Settings(BaseSettings):
    # ZAP
    zap_host: str = "http://zap"
    zap_port: int = 8080
    zap_api_key: str = "changeme-zap-api-key"

    # Agent
    agent_secret_key: str = "changeme-agent-secret"
    reports_dir: str = "/app/reports"

    # LLM Backend: "ollama" | "openai_compat"
    llm_backend: str = "ollama"
    ollama_host: str = "http://ollama:11434"
    ollama_model: str = "llama3"

    # OpenAI-compatible (optional)
    openai_compat_base_url: str = ""
    openai_compat_api_key: str = ""
    openai_compat_model: str = "llama3-8b-8192"

    # Security
    allowed_url_prefixes: str = "http://localhost,http://testphp.vulnweb.com"
    rate_limit_per_minute: int = 5

    # Redis queue
    redis_url: str = "redis://redis:6379/0"
    use_queue: bool = True

    model_config = {"env_file": ".env", "extra": "ignore"}

    @property
    def zap_base(self) -> str:
        return f"{self.zap_host}:{self.zap_port}"

    @property
    def allowed_prefixes(self) -> List[str]:
        return [p.strip() for p in self.allowed_url_prefixes.split(",") if p.strip()]


settings = Settings()

# Ensure reports dir exists
os.makedirs(settings.reports_dir, exist_ok=True)
