"""Shared feature definition so training and live detection stay in sync."""

FEATURES = [
    "packets",
    "bytes",
    "avg_pkt_size",
    "syn_count",
    "syn_ratio",
    "unique_dst_ports",
    "unique_dst_ips",
    "pkts_per_sec",
]
# Column order emitted by the C++ sniffer: src_ip followed by FEATURES.
CSV_HEADER = ["src_ip"] + FEATURES
