import numpy as np
from sklearn.ensemble import IsolationForest

class AnomalyDetector:
    """Uses Isolation Forest to detect unusual traffic patterns"""
    def __init__(self):
        self.model = IsolationForest(contamination=0.1, random_state=42)
        self.trained = False

    def extract_features(self, logs: list) -> np.ndarray:
        """Convert raw log entries to numeric feature matrix"""
        features = []
        for log in logs:
            features.append([
                float(log.get("ms", 0)),
                int(log.get("status", 200)),
                1 if log.get("flagged") == "True" else 0,
                len(log.get("path", "")),
            ])
        return np.array(features)

    def train(self, logs: list) -> bool:
        if len(logs) < 20:
            return False
        X = self.extract_features(logs)
        self.model.fit(X)
        self.trained = True
        return True

    def predict(self, log_entry: dict) -> tuple:
        """Returns (is_anomaly, anomaly_score)"""
        if not self.trained:
            return False, 0.0
        X = self.extract_features([log_entry])
        score = self.model.score_samples(X)[0]
        prediction = self.model.predict(X)[0]
        return prediction == -1, float(score)

detector = AnomalyDetector()

async def train_from_redis(redis_client) -> bool:
    entries = await redis_client.xrange("req:logs", count=500)
    logs = [{k.decode(): v.decode() for k, v in e[1].items()} for e in entries]
    if detector.train(logs):
        print(f"✅ Model trained on {len(logs)} samples")
        return True
    return False
