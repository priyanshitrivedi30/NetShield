from pydantic import field_validator
from pydantic_settings import BaseSettings

_PLACEHOLDER_HINTS = ("change", "secret", "placeholder", "example", "your", "default",
                      "password", "replace", "insecure", "test")
MIN_SECRET_LENGTH = 32


class Settings(BaseSettings):
    # Database
    postgres_dsn: str = ""   # set by docker-compose from POSTGRES_* variables

    # Auth
    secret_key: str = ""     # REQUIRED — generate with: openssl rand -hex 32
    algorithm: str = "HS256"
    access_token_expire_minutes: int = 60

    # Login throttling (per username + client IP)
    login_max_attempts: int = 5
    login_window_seconds: int = 300

    # Suricata log written by the sensor container
    eve_json_path: str = "/var/log/suricata/eve.json"
    virustotal_api_key: str = ""
    app_timezone: str = "Asia/Kolkata"

    # Browser origins allowed to call the API (comma-separated)
    cors_origins: str = "http://localhost:8080,http://127.0.0.1:8080"

    log_level: str = "INFO"

    @field_validator("secret_key")
    @classmethod
    def _validate_secret_key(cls, v: str) -> str:
        v = (v or "").strip()
        if not v:
            raise ValueError("SECRET_KEY is not set. Generate one with: openssl rand -hex 32")
        if len(v) < MIN_SECRET_LENGTH:
            raise ValueError(f"SECRET_KEY must be at least {MIN_SECRET_LENGTH} characters")
        if any(hint in v.lower() for hint in _PLACEHOLDER_HINTS):
            raise ValueError("SECRET_KEY looks like a placeholder. Generate one with: openssl rand -hex 32")
        return v

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    model_config = {"env_file": ".env", "case_sensitive": False, "extra": "ignore"}


settings = Settings()
