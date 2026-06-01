from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    secret_key: str
    database_url: str
    redis_url: str = "redis://localhost:6379"
    rate_limit_per_minute: int = 60
    rate_limit_per_hour: int = 1000
    block_threshold: int = 5

    class Config:
        env_file = ".env"

settings = Settings()
