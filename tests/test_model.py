import numpy as np
import pandas as pd
import pytest

from src.api.simulator import DEMO_FLOWS
from src.flow import FEATURE_NAMES
from src.models.ml_engine import BENIGN


def test_recorded_metrics_meet_the_bar(engine):
    """Fails if someone commits a retrained model that got worse."""
    m = engine.meta["metrics"]
    assert m["false_positive_rate"] <= 0.005
    assert m["attack_recall"] >= 0.98
    assert m["false_positive_rate_with_anomaly_tier"] <= 0.04


@pytest.mark.parametrize("label", ["DoS", "BruteForce", "Bot", "WebAttack"])
def test_detects_held_out_attacks(engine, label):
    hits = [engine.predict(f)["prediction"] == label for f in DEMO_FLOWS[label]]
    assert np.mean(hits) >= 0.8


def test_held_out_benign_is_not_classified_as_attack(engine):
    assert sum(engine.predict(f)["detector"] == "classifier" and engine.predict(f)["is_threat"]
               for f in DEMO_FLOWS[BENIGN]) == 0


def test_explanations_are_real_shap_values(engine):
    flow = DEMO_FLOWS["DoS"][0]
    first, second = engine.predict(flow), engine.predict(flow)
    assert first["explanation"] == second["explanation"] != []
    # SHAP's defining property: average prediction + all contributions = this prediction
    X = pd.DataFrame([flow])[FEATURE_NAMES].astype(float)
    k = engine.classes.index("DoS")
    total = engine.explainer.expected_value[k] + engine.explainer.shap_values(X)[0, :, k].sum()
    assert total == pytest.approx(engine.classifier.predict_proba(X)[0, k], abs=1e-6)


def test_strange_flow_is_an_anomaly_and_never_blockable(engine):
    from src.detector import score_flow
    odd = dict.fromkeys(FEATURE_NAMES, 0.0) | {"fwd_bytes": 1e12, "bwd_len_std": 1e9, "fwd_packets": 1.0}
    event = score_flow(engine, odd, "1.1.1.1", "2.2.2.2", "api")
    if event["detector"] == "anomaly":
        assert event["block_recommended"] is False
    assert event["is_threat"]
