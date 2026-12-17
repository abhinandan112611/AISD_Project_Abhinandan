"""Central risk score (0-100) and severity calculation. Weights live in config.py."""

from app.config import settings


def calculate_risk_score(
    failed_attempts: int = 0,
    attempts_per_minute: int = 0,
    targeted_usernames: int = 0,
    successful_after_failures: bool = False,
    ml_anomaly: bool = False
):
    """
    Calculate a centralized cybersecurity risk score.

    Maximum score: 100
    """
    s = settings

    score = 0
    risk_factors = []

    # 1. Failed login frequency
    if failed_attempts >= s.RISK_FAILED_ATTEMPTS_MIN:
        score += s.RISK_FAILED_ATTEMPTS_POINTS
        risk_factors.append("High failed login frequency")

    # 2. Login velocity
    if attempts_per_minute >= s.RISK_VELOCITY_MIN:
        score += s.RISK_VELOCITY_POINTS
        risk_factors.append("High login velocity")

    # 3. Multiple usernames targeted
    if targeted_usernames >= s.RISK_TARGETED_USERNAMES_MIN:
        score += s.RISK_TARGETED_USERNAMES_POINTS
        risk_factors.append("Multiple accounts targeted")

    # 4. Successful login after repeated failures
    if successful_after_failures and failed_attempts >= s.RISK_TAKEOVER_FAILURES_MIN:
        score += s.RISK_TAKEOVER_POINTS
        risk_factors.append("Successful login after repeated failures")

    # 5. Machine learning anomaly evidence
    if ml_anomaly:
        score += s.RISK_ML_POINTS
        risk_factors.append("ML anomaly detected")

    # Keep score within 0–100
    score = min(score, 100)

    # Determine severity
    if score >= s.RISK_CRITICAL_MIN:
        severity = "critical"
    elif score >= s.RISK_HIGH_MIN:
        severity = "high"
    elif score >= s.RISK_MEDIUM_MIN:
        severity = "medium"
    else:
        severity = "low"

    return {
        "risk_score": score,
        "severity": severity,
        "risk_factors": risk_factors
    }
