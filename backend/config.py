from pydantic_settings import BaseSettings
from typing import Optional


class Settings(BaseSettings):
    # Database
    postgres_dsn: str = "postgresql+asyncpg://nids:nidspassword@postgres:5432/nidsdb"
    redis_url: str = "redis://redis:6379/0"

    # Auth
    secret_key: str = ""  # REQUIRED — set SECRET_KEY in .env; app will refuse to start without it
    algorithm: str = "HS256"
    access_token_expire_minutes: int = 60

    # Email notifications
    smtp_host: str = "smtp.gmail.com"
    smtp_port: int = 587
    smtp_user: str = ""           # your Gmail address
    smtp_password: str = ""       # Gmail App Password (not your login password)
    smtp_from: str = ""           # same as smtp_user usually
    alert_email_to: str = ""      # where to send alerts

    # Thresholds — alert when severity count crosses these in the window
    threshold_critical: int = 1   # any critical → immediate alert
    threshold_high: int = 5       # 5 high-severity in window → alert
    threshold_medium: int = 20    # 20 medium in window → alert
    threshold_window_seconds: int = 300  # 5 minute rolling window

    # Cooldown — don't re-alert for same severity for this many seconds
    alert_cooldown_seconds: int = 300

    # Misc
    log_level: str = "INFO"

    model_config = {"env_file": ".env", "case_sensitive": False, "extra": "ignore"}


settings = Settings()
