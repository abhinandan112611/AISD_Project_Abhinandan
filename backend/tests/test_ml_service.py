
from datetime import datetime, timezone

from app.database import SessionLocal
from app.models.login_event import LoginEvent
from app.ml.ml_service import analyze_login_behavior


TEST_IP = "203.0.113.77"
TEST_USERNAME = "ml_integration_test"


def test_ml_service_with_database_events():

    db = SessionLocal()

    try:
        # Remove previous test events for this IP
        db.query(LoginEvent).filter(
            LoginEvent.source_ip == TEST_IP
        ).delete(synchronize_session=False)

        db.commit()

        # Insert simulated login events
        for i in range(5):
            event = LoginEvent(
                attempted_username=TEST_USERNAME,
                source_ip=TEST_IP,
                success=(i == 4),
                timestamp=datetime.now(timezone.utc)
            )
            db.add(event)

        db.commit()

        # Analyze events using the ML service
        result = analyze_login_behavior(
            db=db,
            username=TEST_USERNAME,
            source_ip=TEST_IP
        )

        print("\nML Integration Result:")
        print(result)

        # Verify extracted features
        assert result["features"]["total_attempts"] == 5
        assert result["features"]["failed_attempts"] == 4
        assert result["features"]["targeted_accounts"] == 1

        # Verify ML prediction structure
        assert "is_anomaly" in result["ml_prediction"]
        assert result["ml_prediction"]["model"] == "Isolation Forest"

        print("\nML database integration test PASSED")

    finally:
        # Remove only our test events
        db.query(LoginEvent).filter(
            LoginEvent.source_ip == TEST_IP
        ).delete(synchronize_session=False)

        db.commit()
        db.close()
