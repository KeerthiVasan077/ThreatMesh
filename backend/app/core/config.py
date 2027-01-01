from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

_ROOT_ENV = Path(__file__).resolve().parents[3] / ".env"
_LOCAL_ENV = Path(__file__).resolve().parents[2] / ".env"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(str(_ROOT_ENV), str(_LOCAL_ENV)),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    DATABASE_URL: str = "postgresql+asyncpg://postgres:postgres@localhost:5432/attackpath"
    REDIS_URL: str = "redis://localhost:6379/0"
    NVD_API_KEY: str = ""
    NVD_RATE_LIMIT_NO_KEY: int = 5
    NVD_RATE_LIMIT_WITH_KEY: int = 50
    NVD_RATE_WINDOW_SECONDS: int = 30

    @property
    def nvd_rate_limit(self) -> int:
        return (
            self.NVD_RATE_LIMIT_WITH_KEY
            if self.NVD_API_KEY.strip()
            else self.NVD_RATE_LIMIT_NO_KEY
        )


settings = Settings()
