"""Login-velocity detection: too many login attempts from one IP in a short time."""

from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.config import settings
from app.models.login_event import LoginEvent, OUTCOME_BLOCKED
from app.models.security_alert import SecurityAlert
from app.services.alert_service import create_security_alert


ALERT_TYPE = "High Login Velocity"


def detect_login_velocity(
    db: Session,
    source_ip: str
):
    """
    Count processed login attempts (success or failed, not blocked) from an
    IP in the velocity window and create an alert at the threshold.
    """
    window = settings.VELOCITY_WINDOW_SECONDS

    time_limit = datetime.now(timezone.utc) - timedelta(seconds=window)

    attempts = db.query(LoginEvent).filter(
        LoginEvent.source_ip == source_ip,
        LoginEvent.outcome != OUTCOME_BLOCKED,
        LoginEvent.timestamp >= time_limit
    ).count()

    if attempts >= settings.VELOCITY_THRESHOLD:

        # Avoid duplicate open alerts for this IP
        existing_alert = db.query(SecurityAlert).filter(
            SecurityAlert.alert_type == ALERT_TYPE,
            SecurityAlert.source_ip == source_ip,
            SecurityAlert.status == "open"
        ).first()

        alert_created = False

        if not existing_alert:

            latest_event = db.query(LoginEvent).filter(
                LoginEvent.source_ip == source_ip,
                LoginEvent.timestamp >= time_limit
            ).order_by(
                LoginEvent.timestamp.desc()
            ).first()

            create_security_alert(
                db=db,
                alert_type=ALERT_TYPE,
                description=(
                    f"{attempts} login attempts detected "
                    f"from IP {source_ip} within "
                    f"{window} seconds."
                ),
                risk_score=settings.VELOCITY_RISK_SCORE,
                severity=settings.VELOCITY_SEVERITY,
                source_ip=source_ip,
                login_event_id=(
                    latest_event.id if latest_event else None
                )
            )

            alert_created = True

        return {
            "detected": True,
            "attack_type": ALERT_TYPE,
            "source_ip": source_ip,
            "total_attempts": attempts,
            "alert_created": alert_created,
            "message": "Suspicious login velocity detected."
        }

    return {
        "detected": False,
        "source_ip": source_ip,
        "total_attempts": attempts,
        "alert_created": False,
        "message": "Normal login velocity."
    }
