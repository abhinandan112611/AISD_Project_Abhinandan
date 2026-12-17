"""Request model for a login event."""

import ipaddress

from pydantic import BaseModel, Field, field_validator


class LoginEventCreate(BaseModel):
    attempted_username: str = Field(min_length=1, max_length=50)
    source_ip: str
    success: bool
    user_agent: str | None = Field(default=None, max_length=255)

    @field_validator("attempted_username")
    @classmethod
    def validate_username(cls, value):
        value = value.strip()

        if not value:
            raise ValueError("Username cannot be empty")

        return value

    @field_validator("source_ip")
    @classmethod
    def validate_ip(cls, value):
        try:
            ipaddress.ip_address(value)
        except ValueError:
            raise ValueError("Invalid IP address")

        return value
