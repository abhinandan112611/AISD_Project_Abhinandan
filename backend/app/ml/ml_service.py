"""Run the Isolation Forest on recent login behaviour and raise ML alerts."""

from sqlalchemy.orm import Session

from app.config import settings

from app.ml.feature_extractor import (
    extract_login_features,
    get_feature_vector
)

from app.ml.model_loader import load_trained_model

from app.models.security_alert import SecurityAlert
from app.services.alert_service import create_security_alert


def analyze_login_behavior(
    db: Session,
    username: str,
    source_ip: str
):
    """
    Analyze login behaviour using Isolation Forest.

    If an anomaly is detected, create a security alert
    in PostgreSQL, unless an open ML alert already exists
    for the same source IP.
    """

    # 1. Extract login features from PostgreSQL
    features = extract_login_features(
        db=db,
        username=username,
        source_ip=source_ip
    )

    # 2. Convert features into numerical input
    feature_vector = get_feature_vector(features)

    # 3. Load the trained model
    detector = load_trained_model()

    # 4. Predict login behaviour
    prediction = detector.predict(feature_vector)

    is_anomaly = prediction["is_anomaly"]

    alert_created = False
    alert_id = None

    # 5. Create a database alert if an anomaly is detected
    if is_anomaly:

        # Avoid duplicate open ML alerts for this IP
        existing_alert = db.query(SecurityAlert).filter(
            SecurityAlert.alert_type == "ML Anomaly Detection",
            SecurityAlert.source_ip == source_ip,
            SecurityAlert.status == "open"
        ).first()

        if existing_alert:
            alert_id = existing_alert.id

        else:
            description = (
                f"Isolation Forest detected unusual login "
                f"behaviour for username '{username}' "
                f"from IP '{source_ip}'. "
                f"Total attempts: {features['total_attempts']}, "
                f"Failed attempts: {features['failed_attempts']}, "
                f"Targeted accounts: {features['targeted_accounts']}."
            )

            # Fixed initial severity policy.
            # This is not a calibrated ML probability.
            alert = create_security_alert(
                db=db,
                alert_type="ML Anomaly Detection",
                description=description,
                risk_score=settings.ML_RISK_SCORE,
                severity=settings.ML_SEVERITY,
                source_ip=source_ip
            )

            alert_created = True
            alert_id = alert.id

    # 6. Return analysis results
    return {
        "username": username,
        "source_ip": source_ip,
        "features": features,
        "ml_prediction": prediction,
        "detected": is_anomaly,
        "alert_created": alert_created,
        "alert_id": alert_id,
        "message": (
            "Unusual login behaviour detected."
            if is_anomaly
            else "Login behaviour appears normal."
        )
    }
