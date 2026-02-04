"""
Application configuration settings.
Loads from environment variables with sensible defaults.
"""

import os
from pathlib import Path
from typing import Literal
from pydantic_settings import BaseSettings
from pydantic import Field


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""
    
    # LLM Configuration
    llm_provider: Literal["openai", "anthropic", "google"] = Field(
        default="google",
        description="LLM provider to use"
    )
    llm_api_key: str = Field(
        default="",
        description="API key for the LLM provider"
    )
    llm_model: str = Field(
        default="gemini-2.0-flash",
        description="Model name to use"
    )
    
    # Database
    database_url: str = Field(
        default="sqlite:///./data/honeypot.db",
        description="SQLite database URL"
    )
    
    # Backend
    backend_host: str = Field(default="localhost")
    backend_port: int = Field(default=8000)
    
    # Frontend
    frontend_port: int = Field(default=8501)
    
    # Agent Settings
    max_conversation_length: int = Field(
        default=50,
        description="Maximum number of messages in a conversation"
    )
    memory_window_size: int = Field(
        default=8,
        description="Number of recent messages to include in context"
    )
    response_delay_min: float = Field(
        default=1.5,
        description="Minimum delay before agent response (seconds)"
    )
    response_delay_max: float = Field(
        default=4.0,
        description="Maximum delay before agent response (seconds)"
    )

    # GUVI Hackathon Settings
    honeypot_api_key: str = Field(
        default="dev-api-key-12345",
        description="API key for securing the honeypot endpoint"
    )
    guvi_callback_url: str = Field(
        default="https://hackathon.guvi.in/api/updateHoneyPotFinalResult",
        description="GUVI callback URL"
    )
    
    # Paths
    @property
    def project_root(self) -> Path:
        return Path(__file__).parent.parent
    
    @property
    def data_dir(self) -> Path:
        data_path = self.project_root / "data"
        data_path.mkdir(exist_ok=True)
        return data_path
    
    @property
    def db_path(self) -> Path:
        return self.data_dir / "honeypot.db"
    
    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"
        case_sensitive = False


# Global settings instance
settings = Settings()
