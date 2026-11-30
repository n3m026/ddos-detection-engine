"""Dual-layer detection: ONNX model + deterministic rate rules -> audit log -> mitigation.

Layers, per flow:
- ml: the binary model's attack probability >= its threshold.
- src_rate: the flow's source sent more than src_max_pps over the sliding window.
- dst_rate: the flow's destination received more than dst_max_pps over the window.

Policy:
- Every flagged flow is written to the audit log, grouped per source per batch.
- A source is blocked when src_rate fires, or when the model is very confident
  (p >= ml_block_threshold, default 0.99). A single ML positive at p=0.5 only alerts:
  the model's benign FPR is 1.7% (reports/evaluation.md), and blocking on that would cut
  off real users.
- dst_rate alone only alerts. A destination flood from spoofed sources has no single
  source worth blocking, and the destination is usually the protected service.

Rule timestamps are capture times (flow last_seen), so replaying a pcap is deterministic.
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict
from dataclasses import asdict, dataclass

import pandas as pd

from ddosguard.audit import AuditLog
from ddosguard.features import model_matrix
from ddosguard.mitigation import Mitigator
from ddosguard.model import Detector
from ddosguard.rules import SlidingWindowRateRule


@dataclass(frozen=True)
class PipelineConfig:
    src_max_pps: float = 1000.0
    dst_max_pps: float = 5000.0
    window_s: float = 10.0
    ml_block_threshold: float = 0.99


class DetectionPipeline:
    def __init__(self, detector: Detector, audit: AuditLog, mitigator: Mitigator, config: PipelineConfig = PipelineConfig()):
        self.detector, self.audit, self.mitigator, self.config = detector, audit, mitigator, config
        self.src_rule = SlidingWindowRateRule(config.src_max_pps, config.window_s)
        self.dst_rule = SlidingWindowRateRule(config.dst_max_pps, config.window_s)
        self._lock = threading.Lock()  # rules and the per-batch policy are stateful
        self._rule_clock = 0.0  # never moves backwards, so a late or out-of-order batch cannot break the rules

    def process(self, flows: pd.DataFrame) -> dict:
        """Score a batch of flows (ddosguard.flows schema). Returns a summary with alerts and mitigations."""
        if flows.empty:
            return {"flows": 0, "flagged": 0, "layer_counts": {}, "inference_seconds": 0.0, "alerts": [], "mitigations": []}
        flows = flows.sort_values("last_seen_us", kind="stable").reset_index(drop=True)
        x = model_matrix(flows)
        t0 = time.perf_counter()
        probs = self.detector.attack_probability(x)
        inference_seconds = time.perf_counter() - t0
        families = self.detector.family(x)
        threshold = self.detector.threshold

        alerts: dict[str, dict] = {}
        flagged = 0
        layer_counts: dict[str, int] = defaultdict(int)  # flagged flows per layer, for /metrics
        with self._lock:
            records = flows.to_dict("records")
            for i, row in enumerate(records):
                ts = self._rule_clock = max(self._rule_clock, row["last_seen_us"] / 1e6)
                packets = int(row["Total Fwd Packets"] + row["Total Backward Packets"])
                layers = []
                if probs[i] >= threshold:
                    layers.append("ml")
                if self.src_rule.observe(row["src_ip"], ts, packets):
                    layers.append("src_rate")
                if self.dst_rule.observe(row["dst_ip"], ts, packets):
                    layers.append("dst_rate")
                if not layers:
                    continue
                flagged += 1
                for layer in layers:
                    layer_counts[layer] += 1
                a = alerts.setdefault(row["src_ip"], {
                    "src_ip": row["src_ip"], "flows": 0, "packets": 0, "layers": set(), "dst": set(),
                    "max_probability": 0.0, "families": defaultdict(int), "_best": i,
                })
                a["flows"] += 1
                a["packets"] += packets
                a["layers"].update(layers)
                a["dst"].add(f"{row['dst_ip']}:{row['dst_port']}")
                if "ml" in layers:
                    a["families"][families[i]] += 1
                if probs[i] >= a["max_probability"]:
                    a["max_probability"], a["_best"] = float(probs[i]), i
            self.src_rule.evict_idle(self._rule_clock)
            self.dst_rule.evict_idle(self._rule_clock)

            out_alerts, mitigations = [], []
            for a in alerts.values():
                best = a.pop("_best")
                alert = {
                    **a, "layers": sorted(a["layers"]), "dst": sorted(a["dst"])[:10], "families": dict(a["families"]),
                    "max_probability": round(a["max_probability"], 4),
                    "reasons": self.detector.explain(x[best], 3) if a["max_probability"] >= threshold else [],
                }
                self.audit.append("detection", alert)
                out_alerts.append(alert)
                if "src_rate" in alert["layers"] or alert["max_probability"] >= self.config.ml_block_threshold:
                    why = "src_rate" if "src_rate" in alert["layers"] else f"ml p={alert['max_probability']}"
                    d = self.mitigator.block(a["src_ip"], why)
                    if d.action != "already-blocked":
                        self.audit.append("mitigation", asdict(d) | {"mode": self.mitigator.mode})
                    mitigations.append(asdict(d))
        return {"flows": len(flows), "flagged": flagged, "layer_counts": dict(layer_counts),
                "inference_seconds": inference_seconds, "alerts": out_alerts, "mitigations": mitigations}

    def expire(self) -> list[str]:
        gone = self.mitigator.expire()
        for ip in gone:
            self.audit.append("mitigation_expired", {"ip": ip, "mode": self.mitigator.mode})
        return gone
