#!/usr/bin/env bash
# End-to-end live test: capture loopback traffic with the C++ sniffer while
# demo/loopback_traffic.py generates normal browsing and a port scan, and score
# every window with the trained model. Needs root for the raw socket.
#
#   sudo demo/run_demo.sh            (after training: python src/train.py)
set -euo pipefail
cd "$(dirname "$0")/.."

make -s -C capture
[ -f models/rf_model.joblib ] || { echo "train the model first: python src/train.py" >&2; exit 1; }

out=$(mktemp)
./capture/sniffer lo 4 3 | python3 src/detect.py > "$out" 2>&1 &
pipeline=$!
sleep 0.5
python3 demo/loopback_traffic.py
wait "$pipeline"
cat "$out"

# The scanning host must be flagged and the normal client must not be.
grep -q '^\[ALERT\] 127.0.0.1 ' "$out" || { echo "FAIL: port scan was not detected" >&2; exit 1; }
if grep -q '^\[ALERT\] 127.0.0.3 ' "$out"; then echo "FAIL: normal client was flagged" >&2; exit 1; fi
echo "PASS: port scan detected, normal client not flagged"
