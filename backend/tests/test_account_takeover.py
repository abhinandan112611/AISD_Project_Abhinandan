
from datetime import datetime, timedelta, timezone

from app.database import SessionLocal
from app.models.login_event import LoginEvent
from app.models.security_alert import SecurityAlert
from app.detection.account_takeover import detect_account_takeover


TEST_USERNAME = "takeover_test_user"
TEST_IP = "198.51.100.91"


def cleanup_test_data(db):
    events = db.query(LoginEvent).filter(
        LoginEvent.attempted_username == TEST_USERNAME,
        LoginEvent.source_ip == TEST_IP
    ).all()

    event_ids = [event.id for event in events]

    # Delete alerts referencing test events first
    if event_ids:
        db.query(SecurityAlert).filter(
            SecurityAlert.login_event_id.in_(event_ids)
        ).delete(synchronize_session=False)

    # Delete any remaining test alerts
    db.query(SecurityAlert).filter(
        SecurityAlert.alert_type == "Potential Account Takeover",
        SecurityAlert.source_ip == TEST_IP
    ).delete(synchronize_session=False)

    db.commit()

    # Now delete test login events
    if event_ids:
        db.query(LoginEvent).filter(
            LoginEvent.id.in_(event_ids)
        ).delete(synchronize_session=False)

    db.commit()


def create_login_events(db, failed_count):
    now = datetime.now(timezone.utc)

    # Create failed login attempts before successful login
    for i in range(failed_count):
        event = LoginEvent(
            attempted_username=TEST_USERNAME,
            source_ip=TEST_IP,
            success=False,
            timestamp=now - timedelta(seconds=failed_count - i)
        )
        db.add(event)

    # Create successful login after failed attempts
    successful_event = LoginEvent(
        attempted_username=TEST_USERNAME,
        source_ip=TEST_IP,
        success=True,
        timestamp=now
    )

    db.add(successful_event)
    db.commit()


def test_account_takeover_detection():
    db = SessionLocal()

    try:
        cleanup_test_data(db)

        create_login_events(db, failed_count=3)

        result = detect_account_takeover(
            db=db,
            username=TEST_USERNAME,
            source_ip=TEST_IP
        )

        print("Account takeover detection result:")
        print(result)

        assert result["detected"] is True
        assert result["failed_attempts"] == 3
        assert result["alert_created"] is True

        print("Account takeover detection test PASSED")

    finally:
        cleanup_test_data(db)
        db.close()


def test_normal_login_activity():
    db = SessionLocal()

    try:
        cleanup_test_data(db)

        create_login_events(db, failed_count=2)

        result = detect_account_takeover(
            db=db,
            username=TEST_USERNAME,
            source_ip=TEST_IP
        )

        print("Normal login activity result:")
        print(result)

        assert result["detected"] is False
        assert result["failed_attempts"] == 2

        print("Normal login activity test PASSED")

    finally:
        cleanup_test_data(db)
        db.close()
