"""Command line: ddosguard detect-pcap FILE.

Extracts flows from a pcap, scores each with the verified ONNX model, and prints the
attack verdicts with their top SHAP reasons. --json prints one JSON object per flow.
Exit code 0 means no attack flows, 2 means at least one attack flow, 1 means an error.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ddosguard.features import model_matrix
from ddosguard.flows import flows_from_pcap
from ddosguard.model import ArtifactIntegrityError, Detector


def detect_pcap(path: Path, model_dir: Path | None, top_k: int) -> list[dict]:
    flows = flows_from_pcap(path)
    if flows.empty:
        return []
    det = Detector(model_dir)
    x = model_matrix(flows)
    probs = det.attack_probability(x)
    families = det.family(x)
    out = []
    for i, row in enumerate(flows.to_dict("records")):
        attack = bool(probs[i] >= det.threshold)
        out.append({
            "src": f"{row['src_ip']}:{row['src_port']}", "dst": f"{row['dst_ip']}:{row['dst_port']}",
            "protocol": int(row["Protocol"]), "packets": int(row["Total Fwd Packets"] + row["Total Backward Packets"]),
            "first_seen_us": int(row["first_seen_us"]), "attack_probability": round(float(probs[i]), 4),
            "verdict": "attack" if attack else "benign",
            "family": families[i] if attack else None,
            "reasons": det.explain(x[i], top_k) if attack else [],
        })
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="ddosguard")
    sub = ap.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("detect-pcap", help="score every flow in a pcap file")
    d.add_argument("pcap", type=Path)
    d.add_argument("--models", type=Path, default=None, help="model directory (default: models/ or $DDOSGUARD_MODEL_DIR)")
    d.add_argument("--top-k", type=int, default=3, help="SHAP reasons per attack flow")
    d.add_argument("--json", action="store_true", help="one JSON object per flow")
    d.add_argument("--all", action="store_true", help="also list benign flows")
    args = ap.parse_args(argv)

    try:
        results = detect_pcap(args.pcap, args.models, args.top_k)
    except (OSError, ValueError, ArtifactIntegrityError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

    attacks = [r for r in results if r["verdict"] == "attack"]
    shown = results if args.all else attacks
    if args.json:
        for r in shown:
            print(json.dumps(r))
    else:
        for r in shown:
            reasons = ", ".join(f"{x['feature']}={x['value']:g}" for x in r["reasons"])
            fam = f" [{r['family']}]" if r["family"] else ""
            print(f"{r['verdict']:6} p={r['attack_probability']:.3f}{fam} {r['src']} -> {r['dst']} "
                  f"proto={r['protocol']} pkts={r['packets']}" + (f"  because: {reasons}" if reasons else ""))
        print(f"{len(results)} flows, {len(attacks)} flagged as attack", file=sys.stderr)
    return 2 if attacks else 0


if __name__ == "__main__":
    raise SystemExit(main())
