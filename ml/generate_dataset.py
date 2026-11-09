"""Generate a synthetic dataset of 5-minute security-event windows.

Each row mirrors the features that the dashboard backend computes from the events
stored by the collector (GuardDuty findings, security group changes...).
The lab produces too few real events to train a model, so the dataset is synthetic.
Label 0 = normal window, label 1 = attack window (used only to measure the model).
"""
import argparse
import numpy as np
import pandas as pd

FEATURES = ["event_count", "guardduty_count", "max_severity", "mean_severity",
            "sg_change_count", "distinct_event_types"]


def normal_windows(n, rng):
    ev = rng.poisson(3, n)
    gd = rng.binomial(np.minimum(ev, 3), 0.08)
    mx = np.where(gd > 0, rng.uniform(1, 4, n), 0.0)
    mean = np.where(gd > 0, mx * rng.uniform(0.6, 1.0, n), 0.0)
    sg = rng.binomial(np.minimum(ev, 4), 0.12)
    types = np.where(ev == 0, 0, np.minimum(1 + rng.poisson(0.8, n), np.maximum(ev, 1)))
    return pd.DataFrame({"event_count": ev, "guardduty_count": gd, "max_severity": mx.round(1),
                         "mean_severity": mean.round(1), "sg_change_count": sg,
                         "distinct_event_types": types})


def attack_windows(n, rng):
    rows = []
    kinds = rng.choice(["guardduty_burst", "sg_tampering", "mixed", "critical_single"], n,
                       p=[0.3, 0.3, 0.25, 0.15])
    for k in kinds:
        if k == "guardduty_burst":
            gd = int(rng.integers(6, 26)); sg = int(rng.integers(0, 3)); mx = float(rng.uniform(7, 9))
            mean = mx * float(rng.uniform(0.7, 0.95)); ev = gd + sg + int(rng.poisson(3))
            types = int(rng.integers(2, 5))
        elif k == "sg_tampering":
            sg = int(rng.integers(6, 26)); gd = int(rng.integers(0, 2)); ev = sg + gd + int(rng.poisson(2))
            mx = float(rng.uniform(2, 5)) if gd else 0.0; mean = mx * 0.8; types = int(rng.integers(2, 4))
        elif k == "mixed":
            gd = int(rng.integers(3, 9)); sg = int(rng.integers(3, 9)); mx = float(rng.uniform(5, 8.5))
            mean = mx * float(rng.uniform(0.6, 0.9)); ev = gd + sg + int(rng.poisson(2)); types = int(rng.integers(3, 6))
        else:  # one high-severity finding in a quiet window: subtle, the model may miss some
            gd = 1; sg = 0; mx = float(rng.uniform(8, 9.5)); mean = mx; ev = int(rng.integers(1, 5)); types = int(rng.integers(1, 3))
        rows.append({"event_count": ev, "guardduty_count": gd, "max_severity": round(mx, 1),
                     "mean_severity": round(mean, 1), "sg_change_count": sg,
                     "distinct_event_types": types, "scenario": k})
    return pd.DataFrame(rows)


def build(seed=42, n_train=4000, n_val_norm=1000, n_val_att=150, n_test_norm=1000, n_test_att=150):
    rng = np.random.default_rng(seed)
    parts = []
    for split, nn, na in [("train", n_train, 0), ("val", n_val_norm, n_val_att), ("test", n_test_norm, n_test_att)]:
        norm = normal_windows(nn, rng); norm["label"] = 0; norm["scenario"] = "normal"; norm["split"] = split
        parts.append(norm)
        if na:
            att = attack_windows(na, rng); att["label"] = 1; att["split"] = split; parts.append(att)
    return pd.concat(parts, ignore_index=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="dataset.csv")
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args()
    df = build(a.seed)
    df.to_csv(a.out, index=False)
    print(f"dataset written to {a.out}: {len(df)} rows")
    print(df.groupby(["split", "label"]).size().unstack(fill_value=0))
