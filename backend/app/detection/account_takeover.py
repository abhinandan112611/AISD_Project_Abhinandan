"""Account-takeover detection: repeated failures followed by a success."""

from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.config import settings
from app.models.login_event import (
    LoginEvent,
    OUTCOME_FAILED,
    OUTCOME_SUCCESS,
)
from app.models.security_alert import SecurityAlert
from app.services.alert_service import create_security_alert


ALERT_TYPE = "Potential Account Takeover"


def detect_account_takeover(
    db: Session,
    username: str,
    source_ip: str
):
    """
    Detect a suspicious pattern:
    Multiple failed logins followed by a successful login
    for the same username and source IP.
    """
    window = settings.TAKEOVER_WINDOW_MINUTES

    time_limit = datetime.now(timezone.utc) - timedelta(minutes=window)

    # Find the latest successful login
    successful_event = db.query(LoginEvent).filter(
        LoginEvent.attempted_username == username,
        LoginEvent.source_ip == source_ip,
        LoginEvent.outcome == OUTCOME_SUCCESS,
        LoginEvent.timestamp >= time_limit
    ).order_by(
        LoginEvent.timestamp.desc()
    ).first()

    if not successful_event:
        return {
            "detected": False,
            "username": username,
            "source_ip": source_ip,
            "failed_attempts": 0,
            "alert_created": False,
            "message": "No successful login found in the time window."
        }

    # Count failed attempts before the successful login
    failed_attempts = db.query(LoginEvent).filter(
        LoginEvent.attempted_username == username,
        LoginEvent.source_ip == source_ip,
        LoginEvent.outcome == OUTCOME_FAILED,
        LoginEvent.timestamp >= time_limit,
        LoginEvent.timestamp < successful_event.timestamp
    ).count()

    if failed_attempts < settings.TAKEOVER_FAILURE_THRESHOLD:
        return {
            "detected": False,
            "username": username,
            "source_ip": source_ip,
            "failed_attempts": failed_attempts,
            "alert_created": False,
            "message": "No suspicious account takeover pattern detected."
        }

    # Avoid creating duplicate open alerts
    existing_alert = db.query(SecurityAlert).filter(
        SecurityAlert.alert_type == ALERT_TYPE,
        SecurityAlert.source_ip == source_ip,
        SecurityAlert.login_event_id == successful_event.id,
        SecurityAlert.status == "open"
    ).first()

    alert_created = False

    if not existing_alert:
        create_security_alert(
            db=db,
            alert_type=ALERT_TYPE,
            description=(
                f"{failed_attempts} failed login attempts followed "
                f"by a successful login for username '{username}' "
                f"from IP {source_ip} within "
                f"{window} minutes. "
                "This may indicate a potential account takeover."
            ),
            risk_score=settings.TAKEOVER_RISK_SCORE,
            severity=settings.TAKEOVER_SEVERITY,
            source_ip=source_ip,
            login_event_id=successful_event.id
        )

        alert_created = True

    return {
        "detected": True,
        "attack_type": ALERT_TYPE,
        "username": username,
        "source_ip": source_ip,
        "failed_attempts": failed_attempts,
        "alert_created": alert_created,
        "message": "Potential account takeover pattern detected."
    }
