"""Generate a labelled dataset of per-source traffic windows.

Each row summarises one source IP over a fixed capture window using the same
features the C++ sniffer computes. Label 0 = safe, 1 = unsafe.

Unsafe traffic is simulated as port scans, SYN floods and bulk exfiltration.
The data is synthetic (no public packet capture is bundled), but the feature
distributions are designed to resemble those attack patterns. Swap in real
flow data by producing a CSV with the same columns as features.FEATURES + label.
"""
import argparse
import os

import numpy as np
import pandas as pd

from features import FEATURES


def _normal(rng, n):
    packets = rng.integers(5, 400, n)
    avg = rng.normal(600, 250, n).clip(60, 1500)
    syn = np.minimum(packets, rng.poisson(2, n) + 1)
    ports = rng.integers(1, 6, n)
    ips = rng.integers(1, 5, n)
    secs = rng.uniform(5, 10, n)
    return packets, avg, syn, ports, ips, secs


def _port_scan(rng, n):
    packets = rng.integers(80, 1500, n)
    avg = rng.normal(70, 12, n).clip(40, 120)
    syn = (packets * rng.uniform(0.85, 1.0, n)).astype(int)
    ports = rng.integers(60, 1000, n)
    ips = rng.integers(1, 4, n)
    secs = rng.uniform(2, 10, n)
    return packets, avg, syn, ports, ips, secs


def _syn_flood(rng, n):
    packets = rng.integers(2000, 20000, n)
    avg = rng.normal(60, 6, n).clip(40, 90)
    syn = (packets * rng.uniform(0.95, 1.0, n)).astype(int)
    ports = rng.integers(1, 4, n)
    ips = rng.integers(1, 3, n)
    secs = rng.uniform(3, 10, n)
    return packets, avg, syn, ports, ips, secs


def _exfil(rng, n):
    packets = rng.integers(1500, 9000, n)
    avg = rng.normal(1350, 80, n).clip(1000, 1500)
    syn = rng.poisson(2, n) + 1
    ports = rng.integers(1, 3, n)
    ips = np.ones(n, dtype=int)
    secs = rng.uniform(8, 10, n)
    return packets, avg, syn, ports, ips, secs


def _stealth_scan(rng, n):
    """Slow, low-volume scans that overlap with busy normal hosts."""
    packets = rng.integers(15, 240, n)
    avg = rng.normal(100, 50, n).clip(40, 400)
    syn = (packets * rng.uniform(0.35, 0.9, n)).astype(int)
    ports = rng.integers(4, 40, n)
    ips = rng.integers(1, 5, n)
    secs = rng.uniform(6, 10, n)
    return packets, avg, syn, ports, ips, secs


def _busy_normal(rng, n):
    """Legit heavy users (downloads, browsers opening many connections)."""
    packets = rng.integers(500, 6000, n)
    avg = rng.normal(1000, 350, n).clip(100, 1500)
    syn = rng.poisson(15, n) + 1
    ports = rng.integers(2, 25, n)
    ips = rng.integers(2, 20, n)
    secs = rng.uniform(7, 10, n)
    return packets, avg, syn, ports, ips, secs


def _chatty_normal(rng, n):
    """Legit hosts making many short connections (DNS, APIs, polling clients).

    These look a lot like slow scans: small packets, a high share of SYNs and
    several destination ports. They are what makes the problem non-trivial.
    """
    packets = rng.integers(15, 220, n)
    avg = rng.normal(140, 60, n).clip(50, 400)
    syn = (packets * rng.uniform(0.1, 0.55, n)).astype(int)
    ports = rng.integers(2, 22, n)
    ips = rng.integers(2, 12, n)
    secs = rng.uniform(5, 10, n)
    return packets, avg, syn, ports, ips, secs


def _frame(parts, label):
    packets, avg, syn, ports, ips, secs = parts
    packets = packets.astype(float)
    df = pd.DataFrame({
        "packets": packets,
        "bytes": packets * avg,
        "avg_pkt_size": avg,
        "syn_count": syn,
        "syn_ratio": np.minimum(syn / packets, 1.0),
        "unique_dst_ports": ports,
        "unique_dst_ips": ips,
        "pkts_per_sec": packets / secs,
    })
    df["label"] = label
    return df


def generate(n_safe=6000, n_unsafe=2400, seed=42):
    rng = np.random.default_rng(seed)
    busy = n_safe // 8
    chatty = n_safe // 8
    stealth = n_unsafe // 6
    k = (n_unsafe - stealth) // 3
    frames = [
        _frame(_normal(rng, n_safe - busy - chatty), 0),
        _frame(_busy_normal(rng, busy), 0),
        _frame(_chatty_normal(rng, chatty), 0),
        _frame(_port_scan(rng, k), 1),
        _frame(_syn_flood(rng, k), 1),
        _frame(_exfil(rng, k), 1),
        _frame(_stealth_scan(rng, n_unsafe - 3 * k), 1),
    ]
    df = pd.concat(frames, ignore_index=True).sample(frac=1, random_state=seed)
    return df[FEATURES + ["label"]].reset_index(drop=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="data/traffic_windows.csv")
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    df = generate(seed=args.seed)
    df.to_csv(args.out, index=False)
    print(f"wrote {len(df)} windows ({int(df['label'].sum())} unsafe) to {args.out}")
