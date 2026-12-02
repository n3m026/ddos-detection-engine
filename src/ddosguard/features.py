"""Model features: CIC columns that ddosguard.flows recomputes from packets with the same definition.

The model trains on CICFlowMeter columns (CIC-DDoS2019) and serves on flows that
ddosguard.flows extracts from pcap. A feature is kept only if it can be recomputed
from packets with CICFlowMeter's definition, in the same unit. Every one of the 77 CIC
columns is either in FEATURE_UNITS or in EXCLUDED with a reason; tests/test_features.py
enforces this, and tests/test_flows_parity.py checks the extractor against an
independent packet-level reference.

NFStream was the first plan. It was dropped because its timestamps are whole
milliseconds (measured in M3; see ddosguard.flows).

Units: all times are integer microseconds, as in CIC; lengths are transport payload bytes.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

_US, _B, _PKT = "us", "bytes", "packets"
# CIC column -> unit, in model input order.
FEATURE_UNITS: dict[str, str] = {
    "Protocol": "IP protocol number",
    "Flow Duration": _US,
    "Total Fwd Packets": _PKT,
    "Total Backward Packets": _PKT,
    "Fwd Packets Length Total": _B,
    "Bwd Packets Length Total": _B,
    **{f"{d} Packet Length {s}": _B for d in ("Fwd", "Bwd") for s in ("Max", "Min", "Mean", "Std")},
    **{f"Packet Length {s}": _B for s in ("Min", "Max", "Mean", "Std")},
    **{f"Flow IAT {s}": _US for s in ("Mean", "Std", "Max", "Min")},
    **{f"{d} IAT {s}": _US for d in ("Fwd", "Bwd") for s in ("Total", "Mean", "Std", "Max", "Min")},
}
BASE_FEATURES: tuple[str, ...] = tuple(FEATURE_UNITS)

# Recomputed by model_matrix() from base features, on both sides, so the formula is
# identical. Checked against the CIC columns: relative error < 1e-7 on day 03-11.
DERIVED_FEATURES: tuple[str, ...] = ("Flow Packets/s", "Flow Bytes/s", "Fwd Packets/s", "Bwd Packets/s")

# Scale-free shape features (coefficients of variation and ratios), also recomputed from base
# features. They describe how uniform a flow is rather than how many bytes it carries, so the
# model has signal that a byte-padding attacker does not shift the way raw lengths shift.
INVARIANT_FEATURES: tuple[str, ...] = (
    "Packet Length CV", "Fwd Packet Length CV", "Bwd Packet Length CV",
    "Flow IAT CV", "Fwd IAT CV", "Flow IAT Max/Mean", "Bwd/Fwd Packet Ratio",
)

MODEL_FEATURES: tuple[str, ...] = BASE_FEATURES + DERIVED_FEATURES + INVARIANT_FEATURES

EXCLUDED: dict[str, tuple[str, ...]] = {
    # Measured in this release: binary 0/1 instead of counts, never set on UDP, and SYN set in
    # only 0.018% of Syn-flood flows. A packet-level flag counter would not match them.
    "CICFlowMeter TCP flag columns are broken in this dataset": (
        "SYN Flag Count", "ACK Flag Count", "RST Flag Count", "URG Flag Count", "CWE Flag Count",
        "Fwd PSH Flags", "FIN Flag Count", "PSH Flag Count", "ECE Flag Count",
        "Bwd PSH Flags", "Fwd URG Flags", "Bwd URG Flags",
    ),
    "constant on both days (reports/data_report.md)": (
        "Fwd Avg Bytes/Bulk", "Fwd Avg Packets/Bulk", "Fwd Avg Bulk Rate",
        "Bwd Avg Bytes/Bulk", "Bwd Avg Packets/Bulk", "Bwd Avg Bulk Rate",
    ),
    "left out to keep the extractor small; CICFlowMeter-specific semantics (header, window, active/idle, subflow, segment)": (
        "Fwd Header Length", "Bwd Header Length", "Init Fwd Win Bytes", "Init Bwd Win Bytes",
        "Fwd Act Data Packets", "Fwd Seg Size Min", "Active Mean", "Active Std", "Active Max",
        "Active Min", "Idle Mean", "Idle Std", "Idle Max", "Idle Min", "Subflow Fwd Packets",
        "Subflow Fwd Bytes", "Subflow Bwd Packets", "Subflow Bwd Bytes",
    ),
    "duplicates a kept feature (CIC computes it differently or redundantly)": (
        "Packet Length Variance", "Avg Packet Size", "Avg Fwd Segment Size", "Avg Bwd Segment Size",
        "Down/Up Ratio",
    ),
    "recomputed from base features (DERIVED_FEATURES)": DERIVED_FEATURES,
}


def model_matrix(df: pd.DataFrame) -> np.ndarray:
    """Return the float32 model input, in MODEL_FEATURES order, from CIC-named base columns."""
    base = df[list(BASE_FEATURES)].to_numpy(dtype=np.float64)
    col = {name: base[:, i] for i, name in enumerate(BASE_FEATURES)}
    # CIC's minimum duration is 1 us; single-packet flows have duration 0. Same floor on both sides.
    seconds = np.maximum(col["Flow Duration"], 1.0) / 1e6
    fwd_p, bwd_p = col["Total Fwd Packets"], col["Total Backward Packets"]
    total_bytes = col["Fwd Packets Length Total"] + col["Bwd Packets Length Total"]
    derived = np.column_stack([(fwd_p + bwd_p) / seconds, total_bytes / seconds, fwd_p / seconds, bwd_p / seconds])

    def ratio(a, b):
        return np.divide(a, b, out=np.zeros_like(a), where=b > 0)

    invariant = np.column_stack([
        ratio(col["Packet Length Std"], col["Packet Length Mean"]),
        ratio(col["Fwd Packet Length Std"], col["Fwd Packet Length Mean"]),
        ratio(col["Bwd Packet Length Std"], col["Bwd Packet Length Mean"]),
        ratio(col["Flow IAT Std"], col["Flow IAT Mean"]),
        ratio(col["Fwd IAT Std"], col["Fwd IAT Mean"]),
        ratio(col["Flow IAT Max"], col["Flow IAT Mean"]),
        ratio(bwd_p, fwd_p),
    ])
    return np.hstack([base, derived, invariant]).astype(np.float32)
