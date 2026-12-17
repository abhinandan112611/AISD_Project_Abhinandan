"""Shared response models: the protection error format and simple messages."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


ErrorCode = Literal[
    "ACCOUNT_LOCKED",
    "IP_BLOCKED",
    "RATE_LIMITED",
    "TOO_SOON",
    "CAPTCHA_REQUIRED",
    "CAPTCHA_INVALID",
    "INVALID_CREDENTIALS",
]


class ErrorResponse(BaseModel):
    """Error body for login protections (sent with Retry-After when relevant)."""

    code: ErrorCode
    message: str
    retry_after_seconds: int | None = Field(
        default=None, description="Seconds until a new attempt may succeed."
    )
    captcha_required: bool = Field(
        default=False, description="True when the next attempt must include a solved CAPTCHA."
    )

    model_config = ConfigDict(json_schema_extra={
        "examples": [{
            "code": "ACCOUNT_LOCKED",
            "message": "Too many failed login attempts. This account is temporarily locked.",
            "retry_after_seconds": 1200,
            "captcha_required": False
        }]
    })


class DetailResponse(BaseModel):
    """Standard FastAPI error body ({"detail": ...}) used by other endpoints."""

    detail: str


class MessageResponse(BaseModel):
    message: str


class HealthResponse(BaseModel):
    status: str = Field(examples=["healthy"])


class RootResponse(BaseModel):
    message: str
    status: str
