import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from generate_data import generate
from train import train
from features import FEATURES, CSV_HEADER
from detect import score_row


def test_dataset_shape_and_labels():
    df = generate(n_safe=300, n_unsafe=120)
    assert list(df.columns) == FEATURES + ["label"]
    assert set(df["label"].unique()) == {0, 1}
    assert (df["syn_ratio"] <= 1).all()


def test_model_separates_classes():
    df = generate(n_safe=1500, n_unsafe=600)
    model, X_te, y_te = train(df)
    assert (model.predict(X_te) == y_te).mean() > 0.95


def test_score_row_flags_syn_flood():
    df = generate(n_safe=1500, n_unsafe=600)
    model, _, _ = train(df)
    flood = ["10.0.0.9", "9000", "540000", "60", "9000", "1.0", "1", "1", "1800"]
    normal = ["10.0.0.5", "120", "72000", "600", "3", "0.025", "2", "2", "20"]
    assert len(flood) == len(CSV_HEADER)
    assert score_row(model, flood) > 0.5
    assert score_row(model, normal) < 0.5
