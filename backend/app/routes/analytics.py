"""Analytics endpoint: aggregated counts for the dashboard."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.login_event import LoginEvent
from app.models.security_alert import SecurityAlert
from app.models.incident import Incident
from app.security.dependencies import get_current_user
from app.schemas.analytics import AnalyticsSummary


router = APIRouter(
    prefix="/analytics",
    tags=["Analytics Dashboard"]
)


@router.get(
    "/summary",
    response_model=AnalyticsSummary,
    summary="Dashboard summary",
    description="Totals of login attempts, alerts by severity and incidents by status."
)
def get_analytics_summary(
    db: Session = Depends(get_db),
    current_user=Depends(get_current_user)
):
    # Login statistics
    total_logins = db.query(LoginEvent).count()

    successful_logins = db.query(LoginEvent).filter(
        LoginEvent.success == True
    ).count()

    failed_logins = db.query(LoginEvent).filter(
        LoginEvent.success == False
    ).count()

    # Security alert statistics
    total_alerts = db.query(SecurityAlert).count()

    critical_alerts = db.query(SecurityAlert).filter(
        SecurityAlert.severity == "critical"
    ).count()

    high_alerts = db.query(SecurityAlert).filter(
        SecurityAlert.severity == "high"
    ).count()

    medium_alerts = db.query(SecurityAlert).filter(
        SecurityAlert.severity == "medium"
    ).count()

    low_alerts = db.query(SecurityAlert).filter(
        SecurityAlert.severity == "low"
    ).count()

    # Incident statistics
    total_incidents = db.query(Incident).count()

    open_incidents = db.query(Incident).filter(
        Incident.status == "open"
    ).count()

    investigating_incidents = db.query(Incident).filter(
        Incident.status == "investigating"
    ).count()

    resolved_incidents = db.query(Incident).filter(
        Incident.status == "resolved"
    ).count()

    return {
        "login_statistics": {
            "total": total_logins,
            "successful": successful_logins,
            "failed": failed_logins
        },
        "alert_statistics": {
            "total": total_alerts,
            "critical": critical_alerts,
            "high": high_alerts,
            "medium": medium_alerts,
            "low": low_alerts
        },
        "incident_statistics": {
            "total": total_incidents,
            "open": open_incidents,
            "investigating": investigating_incidents,
            "resolved": resolved_incidents
        }
    }
