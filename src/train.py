"""Pre-process the dataset, train a Random Forest and report metrics."""
import argparse
import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split

from features import FEATURES


def load_and_clean(path):
    df = pd.read_csv(path)
    df = df.drop_duplicates().dropna()
    for col in ("packets", "bytes", "pkts_per_sec"):
        df = df[df[col] >= 0]
    return df


def train(df, seed=42):
    X, y = df[FEATURES], df["label"]
    X_tr, X_te, y_tr, y_te = train_test_split(
        X, y, test_size=0.25, stratify=y, random_state=seed
    )
    model = RandomForestClassifier(
        n_estimators=200, class_weight="balanced", random_state=seed, n_jobs=-1
    )
    model.fit(X_tr, y_tr)
    return model, X_te, y_te


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", default="data/traffic_windows.csv")
    ap.add_argument("--model", default="models/rf_model.joblib")
    ap.add_argument("--plot", default="models/feature_importance.png")
    args = ap.parse_args()

    df = load_and_clean(args.data)
    model, X_te, y_te = train(df)
    pred = model.predict(X_te)
    print(classification_report(y_te, pred, target_names=["safe", "unsafe"], digits=3))
    print("confusion matrix [[TN FP] [FN TP]]:")
    print(confusion_matrix(y_te, pred))

    joblib.dump(model, args.model)
    imp = pd.Series(model.feature_importances_, index=FEATURES).sort_values()
    imp.plot.barh(title="Feature importance")
    plt.tight_layout()
    plt.savefig(args.plot, dpi=120)
    print(f"saved model to {args.model}")


if __name__ == "__main__":
    main()
