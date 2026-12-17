
from datetime import datetime, timezone

from app.database import SessionLocal
from app.models.login_event import LoginEvent
from app.models.security_alert import SecurityAlert
from app.ml import ml_service


TEST_IP = "203.0.113.88"
TEST_USERNAME = "ml_alert_test"


class FakeAnomalyDetector:
    """Return a predictable anomaly for testing alert creation."""

    def predict(self, feature_vector):
        return {
            "is_anomaly": True,
            "prediction": -1,
            "anomaly_score": -0.25,
            "model": "Isolation Forest"
        }


def test_ml_anomaly_creates_database_alert(monkeypatch):

    db = SessionLocal()

    try:
        # Remove previous test alerts first
        db.query(SecurityAlert).filter(
            SecurityAlert.alert_type == "ML Anomaly Detection",
            SecurityAlert.source_ip == TEST_IP
        ).delete(synchronize_session=False)

        # Remove previous test events
        db.query(LoginEvent).filter(
            LoginEvent.source_ip == TEST_IP
        ).delete(synchronize_session=False)

        db.commit()

        # Insert simulated login events
        for i in range(5):
            db.add(
                LoginEvent(
                    attempted_username=TEST_USERNAME,
                    source_ip=TEST_IP,
                    success=(i == 4),
                    timestamp=datetime.now(timezone.utc)
                )
            )

        db.commit()

        # Replace the real model loader with a predictable test detector
        monkeypatch.setattr(
            ml_service,
            "load_trained_model",
            lambda: FakeAnomalyDetector()
        )

        # Run ML analysis
        result = ml_service.analyze_login_behavior(
            db=db,
            username=TEST_USERNAME,
            source_ip=TEST_IP
        )

        print("\nML anomaly result:")
        print(result)

        assert result["detected"] is True
        assert result["alert_created"] is True
        assert result["alert_id"] is not None

        # Verify alert exists in PostgreSQL
        alert = db.query(SecurityAlert).filter(
            SecurityAlert.id == result["alert_id"]
        ).first()

        assert alert is not None
        assert alert.alert_type == "ML Anomaly Detection"
        assert alert.risk_score == 75
        assert alert.severity == "high"

        print("\nML security alert saved successfully!")
        print("Alert ID:", alert.id)
        print("Risk score:", alert.risk_score)
        print("Severity:", alert.severity)

    finally:
        # Delete alerts before their referenced events
        db.query(SecurityAlert).filter(
            SecurityAlert.alert_type == "ML Anomaly Detection",
            SecurityAlert.source_ip == TEST_IP
        ).delete(synchronize_session=False)

        db.query(LoginEvent).filter(
            LoginEvent.source_ip == TEST_IP
        ).delete(synchronize_session=False)

        db.commit()
        db.close()
