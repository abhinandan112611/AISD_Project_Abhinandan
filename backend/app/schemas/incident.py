"""Request/response models for incidents."""

from typing import Literal
from datetime import datetime

from pydantic import BaseModel, Field, ConfigDict, model_validator


class IncidentCreate(BaseModel):
    alert_id: int = Field(gt=0)
    title: str = Field(min_length=3, max_length=200)
    description: str | None = None
    priority: Literal["low", "medium", "high", "critical"] = "medium"

    model_config = ConfigDict(json_schema_extra={"examples": [{
        "alert_id": 12,
        "title": "Brute Force Attack Investigation",
        "description": "Investigate repeated failed logins for user 'admin'.",
        "priority": "high"
    }]})


class IncidentUpdate(BaseModel):
    status: Literal["open", "investigating", "resolved"] | None = None
    investigation_notes: str | None = None
    assigned_to: int | None = Field(default=None, gt=0)

    model_config = ConfigDict(json_schema_extra={"examples": [{
        "status": "investigating",
        "investigation_notes": "Source IP belongs to a known VPN range."
    }]})

    @model_validator(mode="after")
    def check_update_fields(self):
        if (
            self.status is None
            and self.investigation_notes is None
            and self.assigned_to is None
        ):
            raise ValueError(
                "Provide status, investigation_notes, or assigned_to to update"
            )

        return self


class IncidentResponse(BaseModel):
    id: int
    alert_id: int
    title: str
    description: str | None
    priority: str
    status: str
    assigned_to: int | None
    investigation_notes: str | None
    created_at: datetime
    updated_at: datetime
    resolved_at: datetime | None

    model_config = ConfigDict(from_attributes=True)
