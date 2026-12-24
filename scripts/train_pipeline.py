"""Train and evaluate the models on CICIDS2017.

    python -m scripts.train_pipeline path/to/CICIDS2017.csv [more.csv ...]
"""
import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.mixture import GaussianMixture
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from src.flow import FEATURE_NAMES, FEATURES, is_scorable
from src.models.ml_engine import BENIGN, MODEL_DIR, to_log

TRAINED = [BENIGN, "DoS", "BruteForce", "Bot", "WebAttack"]
MAX_FPR = 0.001  # classifier alerts
ANOMALY_FPR = 0.02  # low-severity anomaly hints
SEED = 42


def family(label: str) -> str:
    """Map original CICIDS2017 labels (and the grouped sample's) to families."""
    low = label.lower()
    for key, name in (("benign", BENIGN), ("web", "WebAttack"), ("brute", "BruteForce"), ("patator", "BruteForce"),
                      ("dos", "DoS"), ("bot", "Bot"), ("portscan", "PortScan"), ("infiltration", "Infiltration")):
        if key in low:
            return name
    return label


def load(paths):
    df = pd.concat([pd.read_csv(p, encoding="latin-1", low_memory=False) for p in paths], ignore_index=True)
    df.columns = df.columns.str.strip()
    y = df["Label"].astype(str).map(family)
    X = df[list(FEATURES.values())].astype(float)
    X.columns = FEATURE_NAMES
    X = X.replace([np.inf, -np.inf], np.nan).fillna(0)  # zero-duration rates
    ok = (X >= 0).all(axis=1) & is_scorable(X.fwd_len_max, X.bwd_packets, X.fwd_packets + X.bwd_packets)
    data = X[ok].assign(label=y[ok]).drop_duplicates()
    # Identical features under two labels cannot be learned or scored.
    data = data[~data.duplicated(FEATURE_NAMES, keep=False)]
    print(f"{len(df):,} rows read, {len(data):,} usable after filtering and de-duplication")
    return data.reset_index(drop=True)


def classifier():
    return RandomForestClassifier(n_estimators=150, min_samples_leaf=2, class_weight="balanced",
                                  n_jobs=4, random_state=SEED)


def anomaly_model(seed=SEED):
    """Density of benign traffic; flows in low-density regions are unusual."""
    return make_pipeline(StandardScaler(), GaussianMixture(30, reg_covar=1e-3, random_state=seed))


def attack_scores(model, X):
    return 1 - model.predict_proba(X)[:, list(model.classes_).index(BENIGN)]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("csv", nargs="+", type=Path)
    ap.add_argument("--out", type=Path, default=MODEL_DIR)
    args = ap.parse_args()
    data = load(args.csv)
    known = data[data.label.isin(TRAINED)]

    # 60% train, 20% validation (thresholds only), 20% test (reported only)
    train, rest = train_test_split(known, test_size=0.4, stratify=known.label, random_state=SEED)
    val, test = train_test_split(rest, test_size=0.5, stratify=rest.label, random_state=SEED)

    clf = classifier().fit(train[FEATURE_NAMES], train.label)
    benign_val = val[val.label == BENIGN][FEATURE_NAMES]
    threshold = max(0.5, float(np.quantile(attack_scores(clf, benign_val), 1 - MAX_FPR, method="higher")) + 1e-6)

    anomaly = anomaly_model().fit(to_log(train[train.label == BENIGN][FEATURE_NAMES]))
    anomaly_threshold = float(np.quantile(anomaly.score_samples(to_log(benign_val)), ANOMALY_FPR))

    def predict(model, X):
        probs = pd.DataFrame(model.predict_proba(X), columns=model.classes_)
        best = probs.drop(columns=BENIGN).idxmax(axis=1)
        return np.where(1 - probs[BENIGN] >= threshold, best, BENIGN)

    def anomalous(X):
        return anomaly.score_samples(to_log(X)) < anomaly_threshold

    pred = predict(clf, test[FEATURE_NAMES])
    benign = (test.label == BENIGN).to_numpy()
    flagged = pred != BENIGN

    # How does each tier do on an attack family it was never shown?
    unseen = {}
    for fam in [*TRAINED[1:], "Infiltration"]:
        rows = data[data.label == fam][FEATURE_NAMES]
        if rows.empty:
            continue
        model = clf if fam not in TRAINED else classifier().fit(
            *(lambda t: (t[FEATURE_NAMES], t.label))(train[train.label != fam]))
        by_clf, by_anomaly = predict(model, rows) != BENIGN, anomalous(rows)
        unseen[fam] = {"flows": len(rows), "classifier": round(float(by_clf.mean()), 3),
                       "anomaly": round(float(by_anomaly.mean()), 3), "either": round(float((by_clf | by_anomaly).mean()), 3)}

    metrics = {
        "test_flows": len(test),
        "false_positive_rate": round(float(flagged[benign].mean()), 5),
        "attack_recall": round(float(flagged[~benign].mean()), 4),
        "false_positive_rate_with_anomaly_tier": round(
            float((flagged | anomalous(test[FEATURE_NAMES]))[benign].mean()), 5),
        "per_class": {k: {m: round(v, 4) for m, v in r.items()} for k, r in classification_report(
            test.label, pred, labels=TRAINED, output_dict=True, zero_division=0).items() if isinstance(r, dict)},
        "confusion_matrix": {"labels": TRAINED, "rows_true_cols_predicted":
                             confusion_matrix(test.label, pred, labels=TRAINED).tolist()},
        "unseen_family_detection": unseen,
    }
    args.out.mkdir(exist_ok=True)
    joblib.dump(clf, args.out / "classifier.joblib", compress=3)
    joblib.dump(anomaly, args.out / "anomaly.joblib", compress=3)
    (args.out / "metadata.json").write_text(json.dumps({
        "dataset": "CICIDS2017", "features": FEATURE_NAMES, "sklearn": sklearn.__version__,
        "attack_threshold": threshold, "anomaly_threshold": anomaly_threshold, "metrics": metrics}, indent=2) + "\n")
    # Random held-out flows for the dashboard, picked without looking at predictions.
    demo = {lab: g.sample(min(15, len(g)), random_state=SEED)[FEATURE_NAMES].to_dict("records")
            for lab, g in test.groupby("label")}
    (args.out / "demo_flows.json").write_text(json.dumps(demo) + "\n")
    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    main()
