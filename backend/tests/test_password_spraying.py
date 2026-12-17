
from datetime import datetime, timedelta, timezone

from app.database import SessionLocal
from app.models.login_event import LoginEvent
from app.models.security_alert import SecurityAlert
from app.detection.password_spraying import detect_password_spraying


TEST_IP = "198.51.100.80"
TEST_USERNAMES = [
    "spray_test_1",
    "spray_test_2",
    "spray_test_3"
]


def cleanup_test_data(db):
    events = db.query(LoginEvent).filter(
        LoginEvent.source_ip == TEST_IP,
        LoginEvent.attempted_username.in_(TEST_USERNAMES)
    ).all()

    event_ids = [event.id for event in events]

    if event_ids:
        db.query(SecurityAlert).filter(
            SecurityAlert.login_event_id.in_(event_ids)
        ).delete(synchronize_session=False)

    db.query(SecurityAlert).filter(
        SecurityAlert.alert_type == "Password Spraying",
        SecurityAlert.source_ip == TEST_IP
    ).delete(synchronize_session=False)

    db.commit()

    if event_ids:
        db.query(LoginEvent).filter(
            LoginEvent.id.in_(event_ids)
        ).delete(synchronize_session=False)

    db.commit()


def test_password_spraying_detection():
    db = SessionLocal()

    try:
        cleanup_test_data(db)

        # Create three failed login events from one IP
        for username in TEST_USERNAMES:
            event = LoginEvent(
                attempted_username=username,
                source_ip=TEST_IP,
                success=False,
                timestamp=datetime.now(timezone.utc)
            )
            db.add(event)

        db.commit()

        result = detect_password_spraying(
            db=db,
            source_ip=TEST_IP
        )

        print("Password spraying result:")
        print(result)

        assert result["detected"] is True
        assert result["targeted_usernames"] == 3

        print("Password spraying detection test PASSED")

    finally:
        cleanup_test_data(db)
        db.close()


def test_normal_login_activity():
    db = SessionLocal()

    try:
        cleanup_test_data(db)

        # Only two different usernames
        for username in TEST_USERNAMES[:2]:
            event = LoginEvent(
                attempted_username=username,
                source_ip=TEST_IP,
                success=False,
                timestamp=datetime.now(timezone.utc)
            )
            db.add(event)

        db.commit()

        result = detect_password_spraying(
            db=db,
            source_ip=TEST_IP
        )

        print("Normal activity result:")
        print(result)

        assert result["detected"] is False
        assert result["targeted_usernames"] == 2

        print("Normal activity test PASSED")

    finally:
        cleanup_test_data(db)
        db.close()
