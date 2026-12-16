# AI-Powered Network Anomaly Detector

A small cybersecurity project that classifies network traffic as **safe** or **unsafe**. A C++ sniffer captures live packets and summarises them per source IP; a Python scikit-learn Random Forest scores each window in real time.

```
 live packets ──► C++ sniffer (AF_PACKET) ──CSV──► Python detector (Random Forest) ──► [ALERT] / [ok]
```

## Features

- **C++ packet capture** (`capture/sniffer.cpp`): raw-socket capture on Linux, aggregates TCP/UDP traffic per source IP over a configurable time window.
- **Feature engineering** (`src/features.py`): packets, bytes, average packet size, SYN count and ratio, unique destination ports and IPs, packets per second.
- **Pre-processing and training** (`src/train.py`): Pandas cleaning (duplicates, nulls, invalid values), stratified train/test split, Random Forest classifier, precision/recall report and feature-importance plot.
- **Real-time detection** (`src/detect.py`): reads the sniffer's CSV output from stdin and prints an alert for each unsafe window.
- **Validation** (`src/validate_live.py`): replays unseen labelled windows through the same scoring path and reports detection rate and false-positive rate.
- **Tests** (`tests/`): pytest checks for the dataset, the model and the scoring path.

## Traffic types modelled

| Class | Patterns |
|-------|----------|
| Safe | Normal browsing and light usage, plus heavy-but-legitimate users (large downloads) |
| Unsafe | Port scans, SYN floods, bulk data exfiltration, slow "stealth" scans |

## Quick start

```bash
pip install -r requirements.txt

python src/generate_data.py      # writes data/traffic_windows.csv
python src/train.py              # trains the model, prints metrics
python src/validate_live.py      # checks on freshly generated traffic
pytest                           # run the tests
```

### Live capture (Linux, needs root)

```bash
make -C capture
sudo ./capture/sniffer eth0 5 | python src/detect.py
# args: <interface> <window-seconds> [max-windows]
```

Example output:

```
[ok]    192.168.1.20 safe   (p=0.03)
[ALERT] 10.0.0.9 unsafe (p=0.99) packets=9000 syn=9000 dst_ports=1
```

## Important note on the data

The repository does not ship a real packet capture. `generate_data.py` creates **synthetic** per-source traffic windows that mimic the attack patterns above, with some overlap between classes. Results on this data (near-perfect scores) therefore show that the pipeline works end to end. They are **not** a claim about performance on real-world traffic. To evaluate properly, produce a CSV with the same columns from real captures (for example by labelling sniffer output from a lab network) and run `train.py` on it.

## Project layout

```
capture/    C++ live packet sniffer + Makefile
src/        features, data generation, training, detection, validation
tests/      pytest suite
data/       generated dataset
models/     trained model and feature-importance plot
```

## Tech

Python, scikit-learn, Pandas, NumPy, Matplotlib, C++17, Linux raw sockets.
