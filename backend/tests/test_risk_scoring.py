
from app.detection.risk_scoring import calculate_risk_score


def test_low_risk():
    result = calculate_risk_score()

    assert result["risk_score"] == 0
    assert result["severity"] == "low"

    print("Low risk test PASSED:", result)


def test_medium_risk():
    result = calculate_risk_score(
        failed_attempts=5
    )

    assert result["risk_score"] == 25
    assert result["severity"] == "medium"

    print("Medium risk test PASSED:", result)


def test_high_risk():
    result = calculate_risk_score(
        failed_attempts=5,
        attempts_per_minute=9
    )

    assert result["risk_score"] == 45
    assert result["severity"] == "medium"

    print("45-point severity boundary test PASSED:", result)


def test_critical_risk():
    result = calculate_risk_score(
        failed_attempts=5,
        attempts_per_minute=9,
        targeted_usernames=3,
        successful_after_failures=True,
        ml_anomaly=True
    )

    assert result["risk_score"] == 100
    assert result["severity"] == "critical"

    print("Critical risk test PASSED:", result)
