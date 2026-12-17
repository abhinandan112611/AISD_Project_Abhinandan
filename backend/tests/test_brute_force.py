
from datetime import datetime, timezone

from app.database import SessionLocal
from app.models.login_event import LoginEvent
from app.models.security_alert import SecurityAlert
from app.detection.brute_force import detect_brute_force


TEST_USERNAME = "bruteforce_test"
TEST_IP = "192.0.2.10"


def cleanup_test_data(db):
    # Find temporary test login events
    events = db.query(LoginEvent).filter(
        LoginEvent.attempted_username == TEST_USERNAME,
        LoginEvent.source_ip == TEST_IP
    ).all()

    event_ids = [event.id for event in events]

    # Delete alerts referencing test events
    if event_ids:
        db.query(SecurityAlert).filter(
            SecurityAlert.login_event_id.in_(event_ids)
        ).delete(synchronize_session=False)

    # Delete other matching test alerts
    db.query(SecurityAlert).filter(
        SecurityAlert.alert_type == "Brute Force Attack",
        SecurityAlert.source_ip == TEST_IP
    ).delete(synchronize_session=False)

    # Commit alert deletion first
    db.commit()

    # Delete temporary login events
    if event_ids:
        db.query(LoginEvent).filter(
            LoginEvent.id.in_(event_ids)
        ).delete(synchronize_session=False)

    db.commit()


def test_brute_force_detection():
    db = SessionLocal()

    try:
        # Remove previous test data
        cleanup_test_data(db)

        # Insert five simulated failed login attempts
        for _ in range(5):
            event = LoginEvent(
                attempted_username=TEST_USERNAME,
                source_ip=TEST_IP,
                success=False,
                timestamp=datetime.now(timezone.utc)
            )
            db.add(event)

        db.commit()

        # Run the detection algorithm
        result = detect_brute_force(
            db=db,
            username=TEST_USERNAME,
            source_ip=TEST_IP
        )

        print("\nDetection result:")
        print(result)

        assert result["detected"] is True
        assert result["failed_attempts"] >= 5

        # Check whether the alert was saved
        alert = db.query(SecurityAlert).filter(
            SecurityAlert.alert_type == "Brute Force Attack",
            SecurityAlert.source_ip == TEST_IP
        ).first()

        assert alert is not None
        assert alert.risk_score == 25
        assert alert.severity == "medium"

        print("\nSecurity alert created successfully!")
        print("Alert ID:", alert.id)
        print("Risk score:", alert.risk_score)
        print("Severity:", alert.severity)

    finally:
        cleanup_test_data(db)
        db.close()


def test_normal_login_activity():
    db = SessionLocal()

    try:
        result = detect_brute_force(
            db=db,
            username="normal_test_user",
            source_ip="192.0.2.20"
        )

        assert result["detected"] is False

        print("\nNormal login test PASSED")

    finally:
        db.close()
