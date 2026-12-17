"""Request/response models for CAPTCHA, login attempts, blocks and protection settings."""

import ipaddress
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class CaptchaResponse(BaseModel):
    captcha_id: str = Field(description="Send back as captcha_id in POST /auth/login.")
    image: str = Field(description="PNG image as a data URL (usable directly in <img src>).")
    expires_in_seconds: int


# ---------------- Login attempts ----------------

class LoginAttemptResponse(BaseModel):
    id: int
    timestamp: datetime
    attempted_username: str
    source_ip: str
    outcome: Literal["success", "failed", "blocked"]
    block_reason: str | None
    user_agent: str | None

    model_config = ConfigDict(from_attributes=True)


class LoginAttemptPage(BaseModel):
    items: list[LoginAttemptResponse]
    total: int
    page: int
    page_size: int


class OutcomeTotals(BaseModel):
    total: int
    success: int
    failed: int
    blocked: int


class CountByValue(BaseModel):
    value: str
    failed_attempts: int


class LoginAttemptSummary(BaseModel):
    today: OutcomeTotals
    last_7_days: OutcomeTotals
    top_failed_ips: list[CountByValue]
    top_failed_usernames: list[CountByValue]


# ---------------- Blocks ----------------

class BlockResponse(BaseModel):
    id: int
    block_type: Literal["account", "ip"]
    value: str
    reason: str
    source: Literal["automatic", "manual"]
    created_at: datetime
    expires_at: datetime | None
    unblocked_at: datetime | None
    unblocked_by: int | None
    created_by: int | None
    unblocked_by_username: str | None = None
    created_by_username: str | None = None
    seconds_remaining: int | None = Field(
        default=None,
        description="Seconds until an active block expires (null = permanent or no longer active)."
    )

    model_config = ConfigDict(from_attributes=True)


class BlockPage(BaseModel):
    items: list[BlockResponse]
    total: int
    page: int
    page_size: int


class BlocklistCreate(BaseModel):
    ip: str = Field(description="IPv4 or IPv6 address to block.")
    reason: str = Field(min_length=3, max_length=500)
    expires_in_minutes: int | None = Field(
        default=None, ge=1, le=525600,
        description="Leave empty for a block that never expires."
    )

    model_config = ConfigDict(json_schema_extra={
        "examples": [{
            "ip": "203.0.113.45",
            "reason": "Repeated attacks seen in firewall logs",
            "expires_in_minutes": 1440
        }]
    })

    @field_validator("ip")
    @classmethod
    def validate_ip(cls, value: str) -> str:
        try:
            return str(ipaddress.ip_address(value.strip()))
        except ValueError:
            raise ValueError("Enter a valid IPv4 or IPv6 address")


# ---------------- Settings ----------------

class ProtectionSettingsResponse(BaseModel):
    lockout_max_failures: int
    lockout_window_minutes: int
    lockout_duration_minutes: int
    ip_max_failures: int
    ip_failure_window_minutes: int
    ip_block_duration_minutes: int
    ip_max_requests_per_minute: int
    backoff_start_after_failures: int
    backoff_base_seconds: int
    backoff_max_seconds: int
    captcha_after_failures: int
    captcha_ttl_seconds: int
    auto_block_duration_hours: int
    auto_block_exempt_loopback: bool
    demo_allow_simulated_ip: bool
    spraying_username_threshold: int
    spraying_window_minutes: int
    velocity_threshold: int
    velocity_window_seconds: int
