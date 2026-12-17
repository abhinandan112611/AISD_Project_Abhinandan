"""Load the trained anomaly model from app/ml/artifacts."""

from pathlib import Path

import joblib

from app.ml.anomaly_detector import LoginAnomalyDetector


MODEL_PATH = (
    Path(__file__).resolve().parent
    / "artifacts"
    / "login_anomaly_detector.joblib"
)


def load_trained_model():
    """
    Load the previously trained Isolation Forest model.
    """

    if not MODEL_PATH.exists():
        raise FileNotFoundError(
            f"Trained model not found: {MODEL_PATH}"
        )

    detector = joblib.load(MODEL_PATH)

    if not isinstance(detector, LoginAnomalyDetector):
        raise TypeError("Invalid trained model file.")

    if not detector.is_trained:
        raise RuntimeError("Loaded model is not trained.")

    return detector
