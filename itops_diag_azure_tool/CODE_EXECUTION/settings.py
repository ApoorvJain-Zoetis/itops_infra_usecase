# Settings for Codesanity ADK

from functools import lru_cache
from pathlib import Path
from pydantic import Field

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):

    host: str = Field(
        default="0.0.0.0",
        description="Host address",
    )

    port: int = Field(
        default=5000,
        description="Port number",
    )

    allowed_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:4200", "*"],
        description="CORS allowed origins",
    )

    platform_name: str = Field(
        default="Topaz Fabric",
        description="Name of the platform",
    )

    model_config = SettingsConfigDict(
        env_prefix='FABRIC_')


@lru_cache()
def get_settings() -> Settings:
    # Get application settings with caching.
    return Settings()
