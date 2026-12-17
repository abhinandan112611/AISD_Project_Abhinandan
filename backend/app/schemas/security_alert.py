"""Request/response models for security alerts."""

from typing import Literal

from pydantic import BaseModel, Field, ConfigDict


class SecurityAlertCreate(BaseModel):
    alert_type: str = Field(min_length=3, max_length=100)
    description: str = Field(min_length=5)
    risk_score: int = Field(ge=0, le=100)
    severity: Literal["low", "medium", "high", "critical"]
    source_ip: str | None = None

    model_config = ConfigDict(json_schema_extra={"examples": [{
        "alert_type": "Suspicious Login",
        "description": "Login from an unusual country for user 'jane'.",
        "risk_score": 55,
        "severity": "high",
        "source_ip": "203.0.113.7"
    }]})


class SecurityAlertResponse(BaseModel):
    id: int
    alert_type: str
    description: str
    risk_score: int
    severity: str
    source_ip: str | None
    status: str

    model_config = ConfigDict(from_attributes=True)


class AlertStatusUpdateResponse(BaseModel):
    message: str
    alert_id: int
    status: str
