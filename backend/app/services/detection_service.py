"""
Run the rule-based detectors and the ML model after a login attempt,
and apply the automatic 24-hour IP block for Password Spraying and
High Login Velocity.
"""

import logging

from sqlalchemy.orm import Session

from app.detection.account_takeover import detect_account_takeover
from app.detection.brute_force import detect_brute_force
from app.detection.login_velocity import detect_login_velocity
from app.detection.password_spraying import detect_password_spraying
from app.ml.ml_service import analyze_login_behavior
from app.security.login_protection import apply_detector_auto_block


logger = logging.getLogger("app.detection")


def _log(result: dict, username: str | None, ip: str) -> None:
    if result.get("detected"):
        logger.warning(
            "DETECTED | type=%s | user=%s | ip=%s | alert=%s",
            result.get("attack_type", "ML Anomaly Detection"),
            username or "-",
            ip,
            "new" if result.get("alert_created") else "existing",
        )


def run_ml_detection(db: Session, username: str, source_ip: str) -> dict | None:
    """ML anomaly check; failures are logged and never break the login."""
    try:
        result = analyze_login_behavior(db=db, username=username, source_ip=source_ip)
        if result["detected"]:
            logger.warning(
                "DETECTED | type=ML Anomaly Detection | user=%s | ip=%s | score=%.3f",
                username, source_ip, result["ml_prediction"]["anomaly_score"],
            )
        return result
    except Exception:
        logger.exception("ML ERROR | ip=%s", source_ip)
        return None


def _velocity_with_block(db: Session, username: str, ip: str, event_id: int | None):
    result = detect_login_velocity(db=db, source_ip=ip)
    _log(result, username, ip)
    if result["detected"]:
        apply_detector_auto_block(db, ip, "High Login Velocity", event_id)
    return result


def run_failed_login_detectors(db: Session, username: str, ip: str, event_id: int) -> None:
    """Brute force, velocity, spraying and ML after a wrong password."""
    _log(detect_brute_force(db=db, username=username, source_ip=ip), username, ip)

    _velocity_with_block(db, username, ip, event_id)

    spraying = detect_password_spraying(db=db, source_ip=ip)
    _log(spraying, username, ip)
    if spraying["detected"]:
        apply_detector_auto_block(db, ip, "Password Spraying", event_id)

    run_ml_detection(db, username, ip)


def run_successful_login_detectors(db: Session, username: str, ip: str, event_id: int) -> None:
    """Account takeover, velocity and ML after a successful login."""
    _log(detect_account_takeover(db=db, username=username, source_ip=ip), username, ip)
    _velocity_with_block(db, username, ip, event_id)
    run_ml_detection(db, username, ip)
