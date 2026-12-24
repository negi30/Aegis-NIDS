"""Loads the trained models and scores flows. Training: scripts/train_pipeline.py"""
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import shap
import sklearn

from src.flow import FEATURE_NAMES

MODEL_DIR = Path(__file__).resolve().parents[2] / "models_saved"
BENIGN = "BENIGN"

MITRE = {
    "DoS": "T1499 - Endpoint Denial of Service",
    "BruteForce": "T1110 - Brute Force",
    "Bot": "T1071 - Application Layer Protocol",
    "WebAttack": "T1190 - Exploit Public-Facing Application",
    "PortScan": "T1046 - Network Service Discovery",
    "HostSweep": "T1018 - Remote System Discovery",
    "ConnectionFlood": "T1499.002 - Service Exhaustion Flood",
    "SlowDoS": "T1499.002 - Service Exhaustion Flood",
    "SYNFlood": "T1499.001 - OS Exhaustion Flood",
}


def to_log(X):
    return np.log1p(X)


class MLEngine:
    def __init__(self, model_dir=MODEL_DIR):
        model_dir = Path(model_dir)
        self.meta = json.loads((model_dir / "metadata.json").read_text())
        if self.meta["features"] != FEATURE_NAMES:
            raise RuntimeError("Saved model expects different features; run scripts/train_pipeline.py")
        if self.meta["sklearn"] != sklearn.__version__:
            raise RuntimeError(
                f"Model was trained with scikit-learn {self.meta['sklearn']}, found {sklearn.__version__}")
        self.classifier = joblib.load(model_dir / "classifier.joblib")
        self.classifier.n_jobs = 1  # thread start-up costs more than scoring one flow
        self.anomaly = joblib.load(model_dir / "anomaly.joblib")
        self.classes = list(self.classifier.classes_)
        self.explainer = shap.TreeExplainer(self.classifier)

    def predict(self, features: dict, baseline=None) -> dict:
        X = pd.DataFrame([[features[n] for n in FEATURE_NAMES]], columns=FEATURE_NAMES, dtype=float)
        probs = dict(zip(self.classes, self.classifier.predict_proba(X)[0]))
        attack_score = 1.0 - probs[BENIGN]
        result = {"prediction": "Normal", "detector": "classifier", "score": float(probs[BENIGN]),
                  "is_threat": False, "mitre": None, "explanation": []}
        if baseline and baseline.is_normal(X):  # fits this network's own traffic
            return result
        if attack_score >= self.meta["attack_threshold"]:
            label = max((c for c in self.classes if c != BENIGN), key=probs.get)
            result.update(prediction=label, score=float(attack_score), is_threat=True,
                          mitre=MITRE[label], explanation=self.explain(X, label))
        elif baseline or self.anomaly.score_samples(to_log(X))[0] < self.meta["anomaly_threshold"]:
            # Low-confidence hint for an analyst: never blocked on.
            result.update(prediction="Anomaly", detector="anomaly", score=float(attack_score), is_threat=True)
        return result

    def explain(self, X, label, top=6) -> list[dict]:
        """SHAP values: how far each feature moved P(label) from its average."""
        values = self.explainer.shap_values(X, check_additivity=False)[0, :, self.classes.index(label)]
        order = np.argsort(-np.abs(values))[:top]
        return [{"feature": FEATURE_NAMES[i], "value": float(X.iloc[0, i]), "impact": round(float(values[i]), 4)}
                for i in order]
