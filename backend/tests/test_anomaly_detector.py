
import numpy as np
import pytest

from app.ml.anomaly_detector import LoginAnomalyDetector


def test_isolation_forest_training_and_prediction():

    detector = LoginAnomalyDetector()

    # Simulated normal login behaviour.
    # Columns:
    # total_attempts, failed_attempts,
    # failure_ratio, targeted_accounts, login_velocity

    normal_data = np.array([
        [2, 0, 0.0, 1, 0.4],
        [3, 0, 0.0, 1, 0.6],
        [4, 1, 0.25, 1, 0.8],
        [2, 0, 0.0, 1, 0.4],
        [5, 1, 0.20, 2, 1.0],
        [3, 1, 0.33, 1, 0.6],
        [4, 0, 0.0, 1, 0.8],
        [2, 0, 0.0, 1, 0.4],
        [3, 0, 0.0, 1, 0.6],
        [4, 1, 0.25, 2, 0.8],
        [2, 0, 0.0, 1, 0.4],
        [5, 1, 0.20, 1, 1.0],
        [3, 0, 0.0, 1, 0.6],
        [4, 1, 0.25, 1, 0.8],
        [2, 0, 0.0, 1, 0.4],
        [3, 1, 0.33, 1, 0.6],
        [4, 0, 0.0, 1, 0.8],
        [2, 0, 0.0, 1, 0.4],
        [5, 1, 0.20, 2, 1.0],
        [3, 0, 0.0, 1, 0.6],
        [4, 1, 0.25, 1, 0.8],
        [2, 0, 0.0, 1, 0.4],
        [3, 0, 0.0, 1, 0.6],
        [4, 0, 0.0, 1, 0.8],
        [2, 0, 0.0, 1, 0.4]
    ], dtype=float)

    # Train model
    detector.train(normal_data)

    assert detector.is_trained is True

    # Test a normal login pattern
    normal_sample = [[3, 0, 0.0, 1, 0.6]]

    normal_result = detector.predict(normal_sample)

    print("\nNormal login prediction:")
    print(normal_result)

    assert normal_result["model"] == "Isolation Forest"
    assert normal_result["prediction"] in [1, -1]

    # Test an extreme suspicious pattern
    suspicious_sample = [[100, 100, 1.0, 50, 20.0]]

    suspicious_result = detector.predict(suspicious_sample)

    print("\nSuspicious login prediction:")
    print(suspicious_result)

    assert suspicious_result["is_anomaly"] is True

    print("\nIsolation Forest test PASSED")


def test_model_cannot_predict_before_training():

    detector = LoginAnomalyDetector()

    with pytest.raises(RuntimeError):
        detector.predict([[3, 0, 0.0, 1, 0.6]])

    print("\nUntrained model protection test PASSED")
