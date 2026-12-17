"""Brute-force detection: many failed logins for one username from one IP."""

from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.config import settings
from app.models.login_event import LoginEvent, OUTCOME_FAILED
from app.models.security_alert import SecurityAlert
from app.services.alert_service import create_security_alert
from app.detection.risk_scoring import calculate_risk_score


ALERT_TYPE = "Brute Force Attack"


def detect_brute_force(
    db: Session,
    username: str,
    source_ip: str
):
    """
    Count failed logins for (username, IP) in the brute-force window and
    create an alert when the threshold is reached. Blocked attempts are
    not counted as failures.
    """
    window = settings.BRUTE_FORCE_WINDOW_MINUTES

    time_limit = datetime.now(timezone.utc) - timedelta(minutes=window)

    failed_attempts = db.query(LoginEvent).filter(
        LoginEvent.attempted_username == username,
        LoginEvent.source_ip == source_ip,
        LoginEvent.outcome == OUTCOME_FAILED,
        LoginEvent.timestamp >= time_limit
    ).count()

    if failed_attempts >= settings.BRUTE_FORCE_THRESHOLD:

        risk_result = calculate_risk_score(
            failed_attempts=failed_attempts
        )

        existing_alert = db.query(SecurityAlert).filter(
            SecurityAlert.alert_type == ALERT_TYPE,
            SecurityAlert.source_ip == source_ip,
            SecurityAlert.status == "open"
        ).first()

        alert_created = False

        if not existing_alert:
            latest_event = db.query(LoginEvent).filter(
                LoginEvent.attempted_username == username,
                LoginEvent.source_ip == source_ip,
                LoginEvent.outcome == OUTCOME_FAILED
            ).order_by(
                LoginEvent.timestamp.desc()
            ).first()

            create_security_alert(
                db=db,
                alert_type=ALERT_TYPE,
                description=(
                    f"{failed_attempts} failed login attempts "
                    f"for username '{username}' within "
                    f"{window} minutes. "
                    f"Risk factors: "
                    f"{', '.join(risk_result['risk_factors'])}"
                ),
                risk_score=risk_result["risk_score"],
                severity=risk_result["severity"],
                source_ip=source_ip,
                login_event_id=latest_event.id if latest_event else None
            )

            alert_created = True

        return {
            "detected": True,
            "attack_type": ALERT_TYPE,
            "username": username,
            "source_ip": source_ip,
            "failed_attempts": failed_attempts,
            "risk_score": risk_result["risk_score"],
            "severity": risk_result["severity"],
            "risk_factors": risk_result["risk_factors"],
            "alert_created": alert_created,
            "message": "Brute-force attack detected."
        }

    return {
        "detected": False,
        "username": username,
        "source_ip": source_ip,
        "failed_attempts": failed_attempts,
        "risk_score": 0,
        "severity": "low",
        "risk_factors": [],
        "alert_created": False,
        "message": "No brute-force attack detected."
    }
