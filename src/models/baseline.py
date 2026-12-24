"""What normal looks like on *this* network.

The models are trained on a 2017 lab whose speeds and packet sizes differ from
yours. A baseline fitted to local traffic replaces the dataset's idea of
"unusual", and flows that fit it are not reported by the classifier either.
"""
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.mixture import GaussianMixture
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from src.flow import FEATURE_NAMES

BASELINE_PATH = Path(__file__).resolve().parents[2] / "models_saved" / "baseline.joblib"
MIN_FLOWS = 100


class Baseline:
    def __init__(self, model, threshold):
        self.model, self.threshold = model, threshold

    @classmethod
    def fit(cls, rows: list[dict], fpr=0.01):
        if len(rows) < MIN_FLOWS:
            raise ValueError(f"Need at least {MIN_FLOWS} normal flows, got {len(rows)}. Record for longer.")
        X = np.log1p(pd.DataFrame(rows)[FEATURE_NAMES].astype(float))
        fit, held = train_test_split(X, test_size=0.3, random_state=0)
        # The scale floor stops near-constant features from making tiny changes look huge.
        model = make_pipeline(StandardScaler(), GaussianMixture(
            max(1, min(10, len(fit) // 30)), covariance_type="diag", reg_covar=0.05, random_state=0)).fit(fit)
        return cls(model, float(np.quantile(model.score_samples(held), fpr)))

    def is_normal(self, X: pd.DataFrame) -> bool:
        return bool(self.model.score_samples(np.log1p(X))[0] >= self.threshold)

    def save(self, path=BASELINE_PATH):
        joblib.dump((self.model, self.threshold), path)

    @classmethod
    def load(cls, path=BASELINE_PATH):
        return cls(*joblib.load(path)) if Path(path).exists() else None
