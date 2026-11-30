"""Adversarial evasion: how far does detection drop under padding and low-and-slow?

Runs on the real day 03-11 attack flows. Each transform edits the CIC base columns
the way the change would show up in CICFlowMeter, then model_matrix() recomputes the
rates, so the model sees a consistent flow.

- pad(k): the attacker adds k payload bytes to every forward packet. It is capped per
  flow at the MTU payload (1472 B for UDP, 1460 B for TCP), because a sender cannot
  exceed it without fragmenting.
- slow(s): the attacker stretches every inter-arrival time and the duration by a
  factor of s. Packet counts stay the same, so the per-flow packet rate drops by s.

Limit: this is a feature-space simulation of what a real sender would produce, not a
replay. The M5 lab repeats it with hping3 (--data, -i) on real packets.

Usage: python scripts/evasion.py
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

import numpy as np
import pandas as pd

from ddosguard.data import load_day
from ddosguard.features import model_matrix
from ddosguard.model import Detector

PADS = (0, 100, 250, 500, 1000)
SLOWDOWNS = (1, 2, 10, 100, 1000)
TIME_COLS = ("Flow Duration", "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
             "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
             "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min")


def _combined_std(nf, mf, sf, nb, mb, sb):
    """Sample std of all packets, from per-direction count, mean and sample std."""
    n = nf + nb
    m = (nf * mf + nb * mb) / n
    ss = np.clip(nf - 1, 0, None) * sf**2 + nf * (mf - m) ** 2 + np.clip(nb - 1, 0, None) * sb**2 + nb * (mb - m) ** 2
    return np.sqrt(ss / np.clip(n - 1, 1, None))


def pad(df: pd.DataFrame, k: int) -> pd.DataFrame:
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
    d = df.copy()
    for c in TIME_COLS:
        d[c] = d[c].to_numpy(dtype=np.float64) * s
    return d


def recall_table(det: Detector, attacks: pd.DataFrame) -> dict:
    pred = det.attack_probability(model_matrix(attacks)) >= det.threshold
    fams = attacks["family"].to_numpy()
    return {"all_attacks": round(float(pred.mean()), 4)} | {
        f: round(float(pred[fams == f].mean()), 4) for f in sorted(set(fams))
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=Path("reports"))
    args = ap.parse_args()

    det = Detector()
    test = load_day("03-11")
    attacks = test[test["is_attack"]].reset_index(drop=True)
    benign_fpr = float((det.attack_probability(model_matrix(test[~test["is_attack"]])) >= det.threshold).mean())

    rows = []
    for k in PADS:
        padded = pad(attacks, k)
        growth = padded["Fwd Packets Length Total"].sum() / max(attacks["Fwd Packets Length Total"].sum(), 1)
        rows.append({"transform": f"pad {k} B", "attacker_bytes_x": round(float(growth), 2),
                     "attacker_packet_rate_x": 1.0, "recall": recall_table(det, padded)})
    for s in SLOWDOWNS[1:]:
        rows.append({"transform": f"slow x{s}", "attacker_bytes_x": 1.0,
                     "attacker_packet_rate_x": round(1 / s, 4), "recall": recall_table(det, slow(attacks, s))})

    report = {"attack_flows": len(attacks), "benign_fpr_untransformed": round(benign_fpr, 4), "results": rows}
    args.out.mkdir(exist_ok=True)
    (args.out / "evasion.json").write_text(json.dumps(report, indent=2), "utf-8")

    fams = [f for f in rows[0]["recall"] if f != "all_attacks"]
    md = ["# Evasion evaluation (generated by scripts/evasion.py)", "",
          f"{len(attacks)} real day 03-11 attack flows, binary XGBoost, threshold {det.threshold}. "
          f"Benign FPR on untransformed 03-11 benign flows: {benign_fpr:.4f}.", "",
          "Feature-space simulation (see the script docstring). 'Packet rate' is the attacker's packets/s relative to the original.", "",
          "| Transform | Bytes x | Packet rate x | Recall (all) | " + " | ".join(fams) + " |",
          "|---|---:|---:|---:|" + "---:|" * len(fams)]
    for r in rows:
        md.append(f"| {r['transform']} | {r['attacker_bytes_x']} | {r['attacker_packet_rate_x']} | {r['recall']['all_attacks']} | "
                  + " | ".join(str(r["recall"][f]) for f in fams) + " |")
    md += ["", "## Where the deterministic rule takes over", "",
           "`ddosguard.rules.SlidingWindowRateRule` counts packets per destination over a time window and ignores sizes:",
           "- Padding leaves the packet rate unchanged ('Packet rate x' = 1.0), so the rule fires exactly as it would without padding.",
           "- Slowing by s divides the attacker's packet rate by s. Below the rule's max_pps it evades the rule as well, "
           "and that same max_pps is then the most a single destination can receive.",
           "This dataset has no timestamps or IP addresses, so the rule cannot be scored here. The M5 replay lab measures it on live packets.", ""]
    (args.out / "evasion.md").write_text("\n".join(md), "utf-8")
    print("\n".join(md))


if __name__ == "__main__":
    main()
