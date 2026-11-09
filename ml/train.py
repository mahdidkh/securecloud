"""Train and validate the anomaly detection model (OFFLINE, never in production).

1. Fit an Isolation Forest on normal windows only (unsupervised).
2. Choose the alert threshold on the validation split (best F1).
3. Measure the final quality on the untouched test split.
4. Hybrid detector = model OR rule "max severity >= 7" (GuardDuty "High"). Isolation Forest alone
   cannot see a single high-severity finding in a quiet window, so the rule covers that case.
5. Quality gate on the hybrid detector: exit code 1 if below the minimums (used by the CI pipeline).
6. Save model.joblib and metrics.json.
"""
import argparse
import json
import sys
from datetime import datetime, timezone

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import IsolationForest
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score

from generate_dataset import FEATURES, build


def anomaly_score(model, X):
    return -model.score_samples(X)          # higher = more abnormal


def best_threshold(scores, y):
    best_f1, best_t = -1.0, float(np.median(scores))
    for t in np.unique(np.quantile(scores, np.linspace(0.5, 0.999, 400))):
        f = f1_score(y, (scores >= t).astype(int), zero_division=0)
        if f > best_f1:
            best_f1, best_t = f, float(t)
    return best_t


HIGH_SEVERITY_RULE = 7.0


def summarize(y, pred, s=None):
    tn, fp, fn, tp = confusion_matrix(y, pred).ravel()
    out = {"precision": round(float(precision_score(y, pred, zero_division=0)), 4),
           "recall": round(float(recall_score(y, pred)), 4),
           "f1": round(float(f1_score(y, pred)), 4),
           "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}}
    if s is not None:
        out["roc_auc"] = round(float(roc_auc_score(y, s)), 4)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="dataset.csv")
    ap.add_argument("--out", default="model.joblib")
    ap.add_argument("--metrics", default="metrics.json")
    ap.add_argument("--min-f1", type=float, default=0.80)
    ap.add_argument("--min-recall", type=float, default=0.85)
    a = ap.parse_args()

    try:
        df = pd.read_csv(a.data)
    except FileNotFoundError:
        df = build(); df.to_csv(a.data, index=False)

    train = df[df.split == "train"]
    val = df[df.split == "val"]
    test = df[df.split == "test"]

    model = IsolationForest(n_estimators=300, contamination="auto", random_state=42, n_jobs=1)
    model.fit(train[FEATURES].values)

    thr = best_threshold(anomaly_score(model, val[FEATURES].values), val.label.values)
    s_test = anomaly_score(model, test[FEATURES].values)
    pred_ml = (s_test >= thr).astype(int)
    rule = (test.max_severity.values >= HIGH_SEVERITY_RULE).astype(int)
    pred = np.maximum(pred_ml, rule)

    metrics = summarize(test.label, pred)
    metrics["model_only"] = summarize(test.label, pred_ml, s_test)
    metrics["recall_by_scenario"] = {
        k: round(float(pred[(test.scenario == k).values].mean()), 4)
        for k in sorted(test[test.label == 1].scenario.unique())}
    metrics["recall_by_scenario_model_only"] = {
        k: round(float(pred_ml[(test.scenario == k).values].mean()), 4)
        for k in sorted(test[test.label == 1].scenario.unique())}
    metrics.update({"threshold": round(thr, 5), "high_severity_rule": HIGH_SEVERITY_RULE,
                    "n_train": int(len(train)), "n_val": int(len(val)), "n_test": int(len(test)),
                    "gate": {"min_f1": a.min_f1, "min_recall": a.min_recall}})
    passed = metrics["f1"] >= a.min_f1 and metrics["recall"] >= a.min_recall
    metrics["gate_passed"] = bool(passed)

    scale = float(np.std(anomaly_score(model, val[val.label == 0][FEATURES].values))) or 0.05
    bundle = {"model": model, "features": FEATURES, "threshold": thr, "scale": scale,
              "high_severity_rule": HIGH_SEVERITY_RULE,
              "metrics": metrics, "sklearn_version": sklearn.__version__,
              "trained_at": datetime.now(timezone.utc).isoformat()}
    joblib.dump(bundle, a.out)
    with open(a.metrics, "w") as f:
        json.dump(metrics, f, indent=2)

    print(json.dumps(metrics, indent=2))
    print("QUALITY GATE:", "PASSED" if passed else "FAILED")
    sys.exit(0 if passed else 1)


if __name__ == "__main__":
    main()
