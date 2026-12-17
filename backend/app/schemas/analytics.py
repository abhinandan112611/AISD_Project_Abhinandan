"""Response model for the analytics dashboard summary."""

from pydantic import BaseModel


class LoginStatistics(BaseModel):
    total: int
    successful: int
    failed: int


class AlertStatistics(BaseModel):
    total: int
    critical: int
    high: int
    medium: int
    low: int


class IncidentStatistics(BaseModel):
    total: int
    open: int
    investigating: int
    resolved: int


class AnalyticsSummary(BaseModel):
    login_statistics: LoginStatistics
    alert_statistics: AlertStatistics
    incident_statistics: IncidentStatistics
