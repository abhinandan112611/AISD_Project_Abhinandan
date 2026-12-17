"""
Application settings.

Every value can be overridden from backend/.env (or an environment
variable with the same name). All security thresholds live here so the
detectors and login protections contain no magic numbers.
"""

from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    # ---------------- Database ----------------
    DB_HOST: str
    DB_PORT: int
    DB_NAME: str
    DB_USER: str
    DB_PASSWORD: str

    # ---------------- JWT ----------------
    JWT_SECRET_KEY: str
    JWT_ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30

    # ---------------- Login protection ----------------
    # 1. Account lockout
    LOCKOUT_MAX_FAILURES: int = 5
    LOCKOUT_WINDOW_MINUTES: int = 30
    LOCKOUT_DURATION_MINUTES: int = 30

    # 2. IP rate limiting
    IP_MAX_FAILURES: int = 10
    IP_FAILURE_WINDOW_MINUTES: int = 5
    IP_BLOCK_DURATION_MINUTES: int = 30
    IP_MAX_REQUESTS_PER_MINUTE: int = 20

    # 3. Progressive delay (exponential backoff)
    BACKOFF_START_AFTER_FAILURES: int = 2
    BACKOFF_BASE_SECONDS: int = 1
    BACKOFF_MAX_SECONDS: int = 60

    # 4. CAPTCHA
    CAPTCHA_AFTER_FAILURES: int = 3
    CAPTCHA_TTL_SECONDS: int = 300
    CAPTCHA_LENGTH: int = 5

    # 5. Automatic IP blocklist (spraying / velocity)
    AUTO_BLOCK_DURATION_HOURS: int = 24
    AUTO_BLOCK_EXEMPT_LOOPBACK: bool = True

    # Demo only: trust X-Forwarded-For to simulate other client IPs
    DEMO_ALLOW_SIMULATED_IP: bool = False

    # ---------------- Rule-based detectors ----------------
    BRUTE_FORCE_THRESHOLD: int = 5
    BRUTE_FORCE_WINDOW_MINUTES: int = 5

    VELOCITY_THRESHOLD: int = 9
    VELOCITY_WINDOW_SECONDS: int = 60
    VELOCITY_RISK_SCORE: int = 70
    VELOCITY_SEVERITY: str = "high"

    SPRAYING_USERNAME_THRESHOLD: int = 3
    SPRAYING_WINDOW_MINUTES: int = 5
    SPRAYING_RISK_SCORE: int = 75
    SPRAYING_SEVERITY: str = "high"

    TAKEOVER_FAILURE_THRESHOLD: int = 3
    TAKEOVER_WINDOW_MINUTES: int = 5
    TAKEOVER_RISK_SCORE: int = 90
    TAKEOVER_SEVERITY: str = "critical"

    # ---------------- Risk scoring ----------------
    RISK_FAILED_ATTEMPTS_MIN: int = 5
    RISK_FAILED_ATTEMPTS_POINTS: int = 25
    RISK_VELOCITY_MIN: int = 9
    RISK_VELOCITY_POINTS: int = 20
    RISK_TARGETED_USERNAMES_MIN: int = 3
    RISK_TARGETED_USERNAMES_POINTS: int = 20
    RISK_TAKEOVER_FAILURES_MIN: int = 3
    RISK_TAKEOVER_POINTS: int = 20
    RISK_ML_POINTS: int = 15
    RISK_CRITICAL_MIN: int = 75
    RISK_HIGH_MIN: int = 50
    RISK_MEDIUM_MIN: int = 25

    # ---------------- Machine learning ----------------
    ML_WINDOW_MINUTES: int = 5
    ML_RISK_SCORE: int = 75
    ML_SEVERITY: str = "high"

    # ---------------- Protection alerts ----------------
    ACCOUNT_LOCKED_RISK_SCORE: int = 60
    ACCOUNT_LOCKED_SEVERITY: str = "high"
    IP_BLOCKED_RISK_SCORE: int = 70
    IP_BLOCKED_SEVERITY: str = "high"

    model_config = SettingsConfigDict(
        env_file=Path(__file__).resolve().parents[1] / ".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )


settings = Settings()
