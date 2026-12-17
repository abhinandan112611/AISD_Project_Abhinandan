
from datetime import datetime, timezone

from app.database import SessionLocal
from app.models.login_event import LoginEvent
from app.models.security_alert import SecurityAlert
from app.detection.login_velocity import detect_login_velocity


TEST_IP = "198.51.100.25"


def cleanup_test_data(db):
    # Delete related alerts first to respect foreign keys
    db.query(SecurityAlert).filter(
        SecurityAlert.alert_type == "High Login Velocity",
        SecurityAlert.source_ip == TEST_IP
    ).delete(synchronize_session=False)

    db.commit()

    # Delete test login events
    db.query(LoginEvent).filter(
        LoginEvent.source_ip == TEST_IP
    ).delete(synchronize_session=False)

    db.commit()


def test_high_login_velocity_detection():
    db = SessionLocal()

    try:
        cleanup_test_data(db)

        # Insert 9 login attempts within 60 seconds
        for i in range(9):
            event = LoginEvent(
                attempted_username=f"velocity_user_{i}",
                source_ip=TEST_IP,
                success=False,
                timestamp=datetime.now(timezone.utc)
            )
            db.add(event)

        db.commit()

        result = detect_login_velocity(
            db=db,
            source_ip=TEST_IP
        )

        print("\nVelocity detection result:")
        print(result)

        assert result["detected"] is True
        assert result["total_attempts"] >= 9
        assert result["alert_created"] is True

        alert = db.query(SecurityAlert).filter(
            SecurityAlert.alert_type == "High Login Velocity",
            SecurityAlert.source_ip == TEST_IP
        ).first()

        assert alert is not None
        assert alert.risk_score == 70
        assert alert.severity == "high"

        print("\nLogin velocity alert created successfully!")

    finally:
        cleanup_test_data(db)
        db.close()


def test_normal_login_velocity():
    db = SessionLocal()

    try:
        result = detect_login_velocity(
            db=db,
            source_ip="198.51.100.26"
        )

        print("\nNormal velocity result:")
        print(result)

        assert result["detected"] is False

        print("Normal login velocity test PASSED")

    finally:
        db.close()
