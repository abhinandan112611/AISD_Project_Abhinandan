"""Password-spraying detection: one IP failing logins against many usernames."""

from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session
from sqlalchemy import func

from app.config import settings
from app.models.login_event import LoginEvent, OUTCOME_FAILED
from app.models.security_alert import SecurityAlert
from app.services.alert_service import create_security_alert


ALERT_TYPE = "Password Spraying"


def detect_password_spraying(
    db: Session,
    source_ip: str
):
    """
    Detect suspicious login activity where one IP
    targets multiple different usernames.
    """
    window = settings.SPRAYING_WINDOW_MINUTES

    time_limit = datetime.now(timezone.utc) - timedelta(minutes=window)

    # Count distinct usernames with failed logins
    targeted_usernames = db.query(
        func.count(func.distinct(LoginEvent.attempted_username))
    ).filter(
        LoginEvent.source_ip == source_ip,
        LoginEvent.outcome == OUTCOME_FAILED,
        LoginEvent.timestamp >= time_limit
    ).scalar() or 0

    if targeted_usernames >= settings.SPRAYING_USERNAME_THRESHOLD:

        # Check whether an open alert already exists
        existing_alert = db.query(SecurityAlert).filter(
            SecurityAlert.alert_type == ALERT_TYPE,
            SecurityAlert.source_ip == source_ip,
            SecurityAlert.status == "open"
        ).first()

        alert_created = False

        if not existing_alert:

            latest_event = db.query(LoginEvent).filter(
                LoginEvent.source_ip == source_ip,
                LoginEvent.outcome == OUTCOME_FAILED,
                LoginEvent.timestamp >= time_limit
            ).order_by(
                LoginEvent.timestamp.desc()
            ).first()

            create_security_alert(
                db=db,
                alert_type=ALERT_TYPE,
                description=(
                    f"Failed login attempts targeted "
                    f"{targeted_usernames} different usernames "
                    f"from IP {source_ip} within "
                    f"{window} minutes."
                ),
                risk_score=settings.SPRAYING_RISK_SCORE,
                severity=settings.SPRAYING_SEVERITY,
                source_ip=source_ip,
                login_event_id=latest_event.id if latest_event else None
            )

            alert_created = True

        return {
            "detected": True,
            "attack_type": ALERT_TYPE,
            "source_ip": source_ip,
            "targeted_usernames": targeted_usernames,
            "alert_created": alert_created,
            "message": "Suspicious password spraying pattern detected."
        }

    return {
        "detected": False,
        "source_ip": source_ip,
        "targeted_usernames": targeted_usernames,
        "alert_created": False,
        "message": "No password spraying pattern detected."
    }
