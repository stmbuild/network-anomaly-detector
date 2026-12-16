"""Score traffic windows in real time.

Reads CSV rows (src_ip,<features...>) from stdin -- the format emitted by the
C++ sniffer -- and prints an alert for every window classified as unsafe.

    ./capture/sniffer eth0 5 | python src/detect.py
"""
import argparse
import sys
import joblib
import pandas as pd

from features import CSV_HEADER, FEATURES


def score_row(model, fields):
    row = pd.DataFrame([[float(x) for x in fields[1:]]], columns=FEATURES)
    prob = float(model.predict_proba(row)[0][1])
    return prob


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="models/rf_model.joblib")
    ap.add_argument("--threshold", type=float, default=0.5)
    args = ap.parse_args()

    model = joblib.load(args.model)
    total = flagged = 0
    for line in sys.stdin:
        line = line.strip()
        if not line or line.startswith("src_ip"):
            continue
        fields = line.split(",")
        if len(fields) != len(CSV_HEADER):
            continue
        prob = score_row(model, fields)
        total += 1
        if prob >= args.threshold:
            flagged += 1
            print(f"[ALERT] {fields[0]} unsafe (p={prob:.2f}) packets={fields[1]} "
                  f"syn={fields[4]} dst_ports={fields[6]}", flush=True)
        else:
            print(f"[ok]    {fields[0]} safe   (p={prob:.2f})", flush=True)
    print(f"\n{flagged}/{total} windows flagged", file=sys.stderr)


if __name__ == "__main__":
    main()
