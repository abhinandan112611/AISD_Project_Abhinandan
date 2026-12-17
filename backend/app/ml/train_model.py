"""Train the Isolation Forest on simulated normal logins and save it."""

from pathlib import Path

import numpy as np
import joblib

from app.ml.anomaly_detector import LoginAnomalyDetector


# Save the trained model in the artifacts folder
ARTIFACTS_DIR = Path(__file__).resolve().parent / "artifacts"

MODEL_PATH = ARTIFACTS_DIR / "login_anomaly_detector.joblib"


def generate_training_data(samples=1000):
    """
    Generate simulated normal login activity.

    Feature order:
    1. Total attempts
    2. Failed attempts
    3. Failure ratio
    4. Targeted accounts
    5. Login velocity
    """

    rng = np.random.default_rng(seed=42)

    total_attempts = rng.integers(
        low=1,
        high=7,
        size=samples
    )

    failed_attempts = np.array([
        rng.integers(0, min(int(total), 3))
        for total in total_attempts
    ])

    successful_attempts = total_attempts - failed_attempts

    failure_ratio = (
        failed_attempts / total_attempts
    )

    targeted_accounts = rng.choice(
        [1, 2],
        size=samples,
        p=[0.9, 0.1]
    )

    login_velocity = total_attempts / 5.0

    training_data = np.column_stack([
        total_attempts,
        failed_attempts,
        failure_ratio,
        targeted_accounts,
        login_velocity
    ])

    return training_data


def train_and_save_model():
    """
    Train Isolation Forest and save the trained model.
    """

    print("Generating simulated login training data...")

    training_data = generate_training_data(
        samples=1000
    )

    print("Training Isolation Forest model...")

    detector = LoginAnomalyDetector()

    detector.train(training_data)

    # Create artifacts folder if it does not exist
    ARTIFACTS_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    # Save the complete trained detector
    joblib.dump(
        detector,
        MODEL_PATH
    )

    print("\nModel training completed successfully!")
    print(f"Training samples: {len(training_data)}")
    print(f"Features used: {training_data.shape[1]}")
    print(f"Model saved at: {MODEL_PATH}")

    return detector


if __name__ == "__main__":
    train_and_save_model()
