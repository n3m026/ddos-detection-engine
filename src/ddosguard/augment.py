"""Feature-space transforms of CIC flows: payload padding and low-and-slow timing.

Used by scripts/evasion.py (attack simulation) and scripts/train.py (padding augmentation of
real training flows). Each transform edits the CIC base columns the way the change would show
up in CICFlowMeter, so model_matrix() recomputes consistent rates and ratios afterwards.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

TIME_COLS = ("Flow Duration", "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
             "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
             "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min")


def _combined_std(nf, mf, sf, nb, mb, sb):
    """Sample std of all packets, from per-direction count, mean and sample std."""
    n = nf + nb
    m = (nf * mf + nb * mb) / n
    ss = np.clip(nf - 1, 0, None) * sf**2 + nf * (mf - m) ** 2 + np.clip(nb - 1, 0, None) * sb**2 + nb * (mb - m) ** 2
    return np.sqrt(ss / np.clip(n - 1, 1, None))


def pad(df: pd.DataFrame, k) -> pd.DataFrame:
    """Add k payload bytes (scalar or one value per row) to every forward packet, capped at the MTU payload."""
    d = df.copy()
    f64 = lambda c: d[c].to_numpy(dtype=np.float64)  # noqa: E731
    nf, nb = f64("Total Fwd Packets"), f64("Total Backward Packets")
    mtu_payload = np.where(d["Protocol"].to_numpy() == 6, 1460.0, 1472.0)
    kk = np.clip(np.minimum(k, mtu_payload - f64("Fwd Packet Length Max")), 0, None)
    mf_old, mb, sf, sb = f64("Fwd Packet Length Mean"), f64("Bwd Packet Length Mean"), f64("Fwd Packet Length Std"), f64("Bwd Packet Length Std")

    for c in ("Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean"):
        d[c] = f64(c) + kk
    d["Fwd Packets Length Total"] = f64("Fwd Packets Length Total") + kk * nf
    bwd_min = np.where(nb > 0, f64("Bwd Packet Length Min"), np.inf)
    d["Packet Length Max"] = np.maximum(f64("Packet Length Max"), f64("Fwd Packet Length Max"))
    d["Packet Length Min"] = np.minimum(f64("Fwd Packet Length Min"), bwd_min)
    d["Packet Length Mean"] = (f64("Fwd Packets Length Total") + f64("Bwd Packets Length Total")) / (nf + nb)
    # Shifting forward sizes leaves forward std unchanged; the overall std changes only when both
    # directions carry packets. Apply the change the formula predicts on top of CIC's own value.
    delta = _combined_std(nf, mf_old + kk, sf, nb, mb, sb) - _combined_std(nf, mf_old, sf, nb, mb, sb)
    d["Packet Length Std"] = f64("Packet Length Std") + np.where(nb > 0, delta, 0.0)
    return d


def slow(df: pd.DataFrame, s: float) -> pd.DataFrame:
    """Stretch every inter-arrival time and the duration by factor s."""
    d = df.copy()
    for c in TIME_COLS:
        d[c] = d[c].to_numpy(dtype=np.float64) * s
    return d
