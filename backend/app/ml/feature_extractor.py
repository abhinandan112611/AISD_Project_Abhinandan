"""Turn recent login events for an IP into the 5 numeric ML features."""

from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session
from sqlalchemy import func

from app.config import settings
from app.models.login_event import LoginEvent, OUTCOME_BLOCKED


def extract_login_features(
    db: Session,
    username: str,
    source_ip: str
):
    """
    Extract login behaviour features from PostgreSQL.

    Analyses processed login attempts (blocked attempts excluded) from
    the given IP within the ML window (ML_WINDOW_MINUTES).
    """
    window = settings.ML_WINDOW_MINUTES

    time_limit = datetime.now(timezone.utc) - timedelta(minutes=window)

    events = db.query(LoginEvent).filter(
        LoginEvent.source_ip == source_ip,
        LoginEvent.outcome != OUTCOME_BLOCKED,
        LoginEvent.timestamp >= time_limit
    ).all()

    total_attempts = len(events)

    failed_attempts = sum(
        1 for event in events if not event.success
    )

    failure_ratio = (
        failed_attempts / total_attempts
        if total_attempts > 0
        else 0.0
    )

    targeted_accounts = len({
        event.attempted_username
        for event in events
    })

    login_velocity = (
        total_attempts / window
    )

    return {
        "username": username,
        "source_ip": source_ip,
        "total_attempts": total_attempts,
        "failed_attempts": failed_attempts,
        "failure_ratio": failure_ratio,
        "targeted_accounts": targeted_accounts,
        "login_velocity": login_velocity
    }


def get_feature_vector(features: dict):
    """
    Convert extracted features into a numerical
    vector for the Isolation Forest model.
    """

    return [[
        features["total_attempts"],
        features["failed_attempts"],
        features["failure_ratio"],
        features["targeted_accounts"],
        features["login_velocity"]
    ]]
