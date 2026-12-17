"""Isolation Forest wrapper used to spot unusual login behaviour."""

import numpy as np

from sklearn.ensemble import IsolationForest


class LoginAnomalyDetector:
    """
    Isolation Forest model for detecting unusual
    login behaviour.
    """

    def __init__(self):
        self.model = IsolationForest(
            n_estimators=100,
            contamination=0.05,
            random_state=42
        )

        self.is_trained = False

    def train(self, training_data):
        """
        Train the model using examples of normal login activity.

        training_data must be a 2D array with five features:
        total attempts, failed attempts, failure ratio,
        targeted accounts, login velocity.
        """

        data = np.asarray(training_data, dtype=float)

        if data.ndim != 2 or data.shape[1] != 5:
            raise ValueError(
                "Training data must contain exactly five features."
            )

        if len(data) < 20:
            raise ValueError(
                "At least 20 training samples are required."
            )

        if not np.isfinite(data).all():
            raise ValueError(
                "Training data contains invalid numerical values."
            )

        self.model.fit(data)
        self.is_trained = True

    def predict(self, feature_vector):
        """
        Predict whether login behaviour is normal or anomalous.

        Isolation Forest:
        1 = normal
        -1 = anomaly
        """

        if not self.is_trained:
            raise RuntimeError(
                "Model has not been trained yet."
            )

        data = np.asarray(feature_vector, dtype=float)

        if data.ndim == 1:
            data = data.reshape(1, -1)

        if data.ndim != 2 or data.shape[1] != 5:
            raise ValueError(
                "Input must contain exactly five features."
            )

        if not np.isfinite(data).all():
            raise ValueError(
                "Input contains invalid numerical values."
            )

        prediction = int(self.model.predict(data)[0])

        anomaly_score = float(
            self.model.decision_function(data)[0]
        )

        return {
            "is_anomaly": prediction == -1,
            "prediction": prediction,
            "anomaly_score": anomaly_score,
            "model": "Isolation Forest"
        }


anomaly_detector = LoginAnomalyDetector()
