"""Shared feature contract between offline training (research/) and the live IDS.

Both sides must produce the exact same feature vector shape and order for a
model trained on one to be usable on the other. CICIDS2017/2018 ships ~80
flow features computed by CICFlowMeter (a Java tool); reproducing all of them
from live packet captures is impractical, so this module defines a reduced
set of features that are both present in the CICIDS CSVs and cheaply
computable from a live packet stream grouped by 5-tuple flow.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np

# Canonical feature order used everywhere a model consumes a flow. Changing
# this list changes the trained model's input shape, so research/ and ids/
# must always import it from here rather than hardcoding column names.
FEATURE_NAMES: tuple[str, ...] = (
    "flow_duration",
    "total_fwd_packets",
    "total_bwd_packets",
    "total_fwd_bytes",
    "total_bwd_bytes",
    "fwd_packet_length_mean",
    "bwd_packet_length_mean",
    "flow_bytes_per_sec",
    "flow_packets_per_sec",
    "flow_iat_mean",
    "flow_iat_std",
    "fwd_iat_mean",
    "bwd_iat_mean",
    "syn_flag_count",
    "ack_flag_count",
    "fin_flag_count",
    "rst_flag_count",
    "psh_flag_count",
    "down_up_ratio",
    "avg_packet_size",
)

# Maps our canonical name -> the corresponding CICIDS2017/2018 CSV column.
# preprocess.py selects+renames these columns so both pipelines share values.
CICIDS_COLUMN_MAP: dict[str, str] = {
    "flow_duration": "Flow Duration",
    "total_fwd_packets": "Total Fwd Packets",
    "total_bwd_packets": "Total Backward Packets",
    "total_fwd_bytes": "Total Length of Fwd Packets",
    "total_bwd_bytes": "Total Length of Bwd Packets",
    "fwd_packet_length_mean": "Fwd Packet Length Mean",
    "bwd_packet_length_mean": "Bwd Packet Length Mean",
    "flow_bytes_per_sec": "Flow Bytes/s",
    "flow_packets_per_sec": "Flow Packets/s",
    "flow_iat_mean": "Flow IAT Mean",
    "flow_iat_std": "Flow IAT Std",
    "fwd_iat_mean": "Fwd IAT Mean",
    "bwd_iat_mean": "Bwd IAT Mean",
    "syn_flag_count": "SYN Flag Count",
    "ack_flag_count": "ACK Flag Count",
    "fin_flag_count": "FIN Flag Count",
    "rst_flag_count": "RST Flag Count",
    "psh_flag_count": "PSH Flag Count",
    "down_up_ratio": "Down/Up Ratio",
    "avg_packet_size": "Average Packet Size",
}


@dataclass
class FlowKey:
    """5-tuple identifying a flow, direction-normalized (src is the initiator)."""

    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int

    def as_tuple(self) -> tuple[str, str, int, int, int]:
        return (self.src_ip, self.dst_ip, self.src_port, self.dst_port, self.protocol)


@dataclass
class FlowAccumulator:
    """Incrementally aggregates packets for one flow into FEATURE_NAMES values.

    Used live by ids/sniffer.py: call add_packet() for every packet seen on
    the flow, then to_vector() at detection time (flow close or window tick).
    """

    key: FlowKey
    start_time: float
    last_time: float = field(init=False)
    fwd_sizes: list[float] = field(default_factory=list)
    bwd_sizes: list[float] = field(default_factory=list)
    fwd_timestamps: list[float] = field(default_factory=list)
    bwd_timestamps: list[float] = field(default_factory=list)
    all_timestamps: list[float] = field(default_factory=list)
    syn_count: int = 0
    ack_count: int = 0
    fin_count: int = 0
    rst_count: int = 0
    psh_count: int = 0

    def __post_init__(self) -> None:
        self.last_time = self.start_time

    def add_packet(
        self,
        timestamp: float,
        size: int,
        is_forward: bool,
        tcp_flags: str = "",
    ) -> None:
        self.last_time = max(self.last_time, timestamp)
        self.all_timestamps.append(timestamp)
        if is_forward:
            self.fwd_sizes.append(size)
            self.fwd_timestamps.append(timestamp)
        else:
            self.bwd_sizes.append(size)
            self.bwd_timestamps.append(timestamp)

        if "S" in tcp_flags:
            self.syn_count += 1
        if "A" in tcp_flags:
            self.ack_count += 1
        if "F" in tcp_flags:
            self.fin_count += 1
        if "R" in tcp_flags:
            self.rst_count += 1
        if "P" in tcp_flags:
            self.psh_count += 1

    def to_vector(self) -> np.ndarray:
        """Produce a feature vector in FEATURE_NAMES order."""

        duration = max(self.last_time - self.start_time, 1e-6)
        total_fwd_bytes = float(sum(self.fwd_sizes))
        total_bwd_bytes = float(sum(self.bwd_sizes))
        total_bytes = total_fwd_bytes + total_bwd_bytes
        total_packets = len(self.fwd_sizes) + len(self.bwd_sizes)

        values = {
            "flow_duration": duration,
            "total_fwd_packets": float(len(self.fwd_sizes)),
            "total_bwd_packets": float(len(self.bwd_sizes)),
            "total_fwd_bytes": total_fwd_bytes,
            "total_bwd_bytes": total_bwd_bytes,
            "fwd_packet_length_mean": _mean(self.fwd_sizes),
            "bwd_packet_length_mean": _mean(self.bwd_sizes),
            "flow_bytes_per_sec": total_bytes / duration,
            "flow_packets_per_sec": total_packets / duration,
            "flow_iat_mean": _mean(_diffs(self.all_timestamps)),
            "flow_iat_std": _std(_diffs(self.all_timestamps)),
            "fwd_iat_mean": _mean(_diffs(self.fwd_timestamps)),
            "bwd_iat_mean": _mean(_diffs(self.bwd_timestamps)),
            "syn_flag_count": float(self.syn_count),
            "ack_flag_count": float(self.ack_count),
            "fin_flag_count": float(self.fin_count),
            "rst_flag_count": float(self.rst_count),
            "psh_flag_count": float(self.psh_count),
            "down_up_ratio": _safe_div(len(self.bwd_sizes), len(self.fwd_sizes)),
            "avg_packet_size": _safe_div(total_bytes, total_packets),
        }
        return np.array([values[name] for name in FEATURE_NAMES], dtype=np.float64)


def extract_from_cicids_row(row) -> np.ndarray:
    """Extract a FEATURE_NAMES-ordered vector from a raw CICIDS CSV row.

    `row` is a pandas Series (or mapping) using the original CICIDS column
    names, prior to any renaming done in preprocess.py.
    """

    return np.array(
        [float(row[CICIDS_COLUMN_MAP[name]]) for name in FEATURE_NAMES],
        dtype=np.float64,
    )


def _mean(values: list[float]) -> float:
    return float(np.mean(values)) if values else 0.0


def _std(values: list[float]) -> float:
    return float(np.std(values)) if len(values) > 1 else 0.0


def _diffs(timestamps: list[float]) -> list[float]:
    if len(timestamps) < 2:
        return []
    ordered = sorted(timestamps)
    return [b - a for a, b in zip(ordered, ordered[1:])]


def _safe_div(numerator: float, denominator: float) -> float:
    return float(numerator) / float(denominator) if denominator else 0.0
