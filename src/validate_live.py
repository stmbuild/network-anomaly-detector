"""Validate the model against labelled replay traffic, as the sniffer would emit it.

Feeds freshly generated windows (different seed than training) through the same
CSV -> score path used by detect.py and reports accuracy, detection rate and false-positive rate.
"""
import argparse
import joblib
import pandas as pd

from generate_data import generate
from features import FEATURES


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="models/rf_model.joblib")
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()
    model = joblib.load(args.model)
    df = generate(n_safe=2000, n_unsafe=900, seed=args.seed)
    pred = model.predict(df[FEATURES])
    acc = (pred == df["label"]).mean()
    tp = ((pred == 1) & (df["label"] == 1)).sum() / (df["label"] == 1).sum()
    fp = ((pred == 1) & (df["label"] == 0)).sum() / (df["label"] == 0).sum()
    print(f"accuracy={acc:.3f} detection_rate={tp:.3f} false_positive_rate={fp:.3f}")


if __name__ == "__main__":
    main()
