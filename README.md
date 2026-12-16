# AI-Powered Network Anomaly Detector

[![CI](https://github.com/stmbuild/network-anomaly-detector/actions/workflows/ci.yml/badge.svg)](https://github.com/stmbuild/network-anomaly-detector/actions/workflows/ci.yml)

*Originally built in 2025; cleaned up and published to GitHub in December 2026.*

A cybersecurity project that classifies network traffic as **safe** or **unsafe** in real time. A C++ sniffer captures live packets and summarises them per source IP; a scikit-learn Random Forest scores each summary and raises an alert for suspicious hosts.

```
live packets ──► C++ sniffer (AF_PACKET raw socket) ──CSV──► Python detector (Random Forest) ──► [ALERT] / [ok]
```

![Live capture demo](docs/live_demo.png)

*Real output from `demo/run_demo.sh`: the sniffer watches the loopback interface while one host browses a local web server and another runs a 1,024-port scan. The scanner (127.0.0.1) is flagged with p = 1.00; the browsing client and the web server stay green.*

## How it works

1. **Capture (C++).** `capture/sniffer.cpp` opens a raw `AF_PACKET` socket, parses Ethernet → IPv4 → TCP/UDP headers and keeps per-source-IP counters for a fixed time window. At the end of each window it prints one CSV row per source.
2. **Features.** For every source IP and window: packets, bytes, average packet size, SYN count, SYN ratio, unique destination ports, unique destination IPs and packets per second (`src/features.py` defines the order so training and live scoring always match).
3. **Training (Python).** `src/train.py` cleans the data with Pandas (duplicates, nulls, invalid values), makes a stratified 75/25 split and trains a 200-tree Random Forest with balanced class weights.
4. **Detection.** `src/detect.py` reads the sniffer's CSV from stdin and prints `[ALERT]` for every window whose unsafe probability is above the threshold (default 0.5).

## Results

Trained on 8,400 generated traffic windows (6,000 safe, 2,400 unsafe):

| Evaluation | Accuracy | Detection rate | False-positive rate |
|------------|----------|----------------|---------------------|
| Held-out 25% test split | 99.8% | 99.8% (599/600) | 0.3% (4/1,500) |
| Fresh data from a different random seed (`validate_live.py`) | 99.3% | 98.9% | 0.4% |
| Live capture on loopback (`demo/run_demo.sh`) | port scan detected, normal client not flagged | | |

<p>
  <img src="docs/confusion_matrix.png" width="38%" alt="Confusion matrix">
  <img src="docs/feature_importance.png" width="58%" alt="Feature importance">
</p>

SYN ratio is the strongest signal, followed by packet size and SYN count: scans and floods send lots of small connection-opening packets, while normal traffic is dominated by larger data packets.

## Traffic modelled

| Class | Patterns |
|-------|----------|
| Safe | Normal browsing; heavy but legitimate users (large downloads); "chatty" hosts making many short connections (DNS, API polling) |
| Unsafe | Port scans, SYN floods, bulk data exfiltration, slow low-volume "stealth" scans |

The chatty-normal and stealth-scan classes deliberately overlap (small packets, several ports, a high share of SYNs). That overlap is where the remaining errors come from.

## Quick start

```bash
pip install -r requirements.txt

python src/generate_data.py      # writes data/traffic_windows.csv
python src/train.py              # trains the model, prints metrics, saves plots to models/
python src/validate_live.py      # scores freshly generated traffic
pytest                           # unit tests
```

### Live capture (Linux, root)

```bash
make -C capture
sudo ./capture/sniffer eth0 5 | python src/detect.py
# sniffer args: <interface> <window-seconds> [max-windows]

sudo demo/run_demo.sh            # self-contained loopback demo shown above
```

The sniffer enlarges its socket receive buffer so bursts such as a fast scan are not dropped, and prints how many packets the kernel captured and dropped when it exits.

## Known limitations

- **Training data is synthetic.** There is no labelled packet capture in the repo; `generate_data.py` simulates the patterns above. The live loopback test shows the pipeline works on real packets, but accuracy on a production network would have to be measured on labelled captures from that network. Any CSV with the same columns plus a `label` column can be passed to `train.py --data`.
- **The scanned host is also flagged.** In the live demo the scan target (127.0.0.2) is flagged with p = 0.59, because its RST replies go to hundreds of different ports. A next step would be adding RST and ACK ratios as features so replies to a scan look different from the scan itself.
- IPv4 only; one sniffer per interface.

## CI

GitHub Actions runs the unit tests, builds the sniffer with `-Werror`, trains and validates the model and then runs the live loopback demo with `sudo`, failing the build if the port scan is missed or the normal client is flagged.

## Project layout

```
capture/    C++ live packet sniffer + Makefile
src/        features, data generation, training, detection, validation
demo/       loopback traffic generator and end-to-end demo script
tests/      pytest suite
docs/       images used in this README
```

`data/` and `models/` are created when you run the scripts.

## Tech

Python, scikit-learn, Pandas, NumPy, Matplotlib, C++17, Linux raw sockets, GitHub Actions.

## License

MIT
