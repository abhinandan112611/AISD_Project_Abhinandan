"""Create and save security alerts."""

from sqlalchemy.orm import Session

from app.models.security_alert import SecurityAlert


def create_security_alert(
    db: Session,
    alert_type: str,
    description: str,
    risk_score: int,
    severity: str,
    source_ip: str,
    login_event_id: int | None = None
):
    """
    Create and save a security alert in PostgreSQL.
    """

    alert = SecurityAlert(
        login_event_id=login_event_id,
        alert_type=alert_type,
        description=description,
        risk_score=risk_score,
        severity=severity,
        source_ip=source_ip
    )

    db.add(alert)
    db.commit()
    db.refresh(alert)

    return alert
