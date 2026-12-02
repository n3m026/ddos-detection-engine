"""Dual-layer detection: ONNX model + deterministic rate rules -> audit log -> mitigation.

Layers, per flow:
- ml: the binary model's attack probability >= its threshold.
- src_rate: the flow's source sent more than src_max_pps of ONE-WAY traffic over the sliding
  window. Only flows with backward packets < one_way_max_bwd_ratio x forward packets count:
  floods go unanswered (heavy attack flows in CIC-DDoS2019: ratio <= 0.0005), while legitimate
  bulk transfers are ACKed (heavy benign flows: 0.19-4.4; a real 11,418 pps transfer is 1.55).
  Without this, scripts/benign_replay.py saw src_rate block 1-2 benign bulk-transfer hosts.
- syn_rate: the flow's source sent more than syn_max_pps SYN-only packets over the window
  (TCP flag counts from ddosguard.flows; 0 for flows submitted without them).
- dst_rate: the flow's destination received more than dst_max_pps over the window.

Policy (MitigationGate):
- A source is blocked only when a deterministic rule corroborates it (src_rate or syn_rate),
  or when the model flags it in `persistence_windows` consecutive windows of
  `persistence_window_s` with at least `persistence_min_packets` packets across them.
- Any other model hit is a shadow alert: audited and counted, never blocked. The model's
  benign FPR is 1.7% (reports/evaluation.md) and it scored the API's own replies at
  p ~ 0.995 in the live lab, so one window of model output is not enough to act on.
- dst_rate alone only alerts. A destination flood from spoofed sources has no single
  source worth blocking, and the destination is usually the protected service.
- Mitigator's circuit breaker caps automated blocks per minute on top of all this.

Rule timestamps are capture times (flow last_seen), so replaying a pcap is deterministic.
A flow longer than the rule window only contributes the share of its packets that falls inside
the window (uniform-rate assumption): booking all 52,144 packets of a 100 s benign transfer at
its last timestamp made src_rate block 3-5 benign sources in scripts/benign_replay.py.
"""

from __future__ import annotations

import math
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
    syn_max_pps: float = 200.0
    window_s: float = 10.0
    persistence_windows: int = 3
    persistence_window_s: float = 5.0
    persistence_min_packets: int = 100
    one_way_max_bwd_ratio: float = 0.1


class MitigationGate:
    """Remembers, per source, the model-flagged packets in each recent time window.

    persistent() is true when the source was flagged in each of the last k windows up to
    its newest hit, with at least min_packets packets across those windows.
    """

    def __init__(self, k: int, window_s: float, min_packets: int):
        if k < 1 or window_s <= 0:
            raise ValueError("k must be >= 1 and window_s > 0")
        self.k, self.window_s, self.min_packets = k, window_s, min_packets
        self._hits: dict[str, dict[int, int]] = {}

    def record(self, src: str, ts: float, packets: int) -> None:
        w = int(ts // self.window_s)
        windows = self._hits.setdefault(src, {})
        windows[w] = windows.get(w, 0) + packets
        for old in [i for i in windows if i <= w - self.k]:
            del windows[old]

    def persistent(self, src: str) -> bool:
        windows = self._hits.get(src)
        if not windows:
            return False
        last = max(windows)
        span = range(last - self.k + 1, last + 1)
        return all(i in windows for i in span) and sum(windows[i] for i in span) >= self.min_packets

    def evict_idle(self, now: float) -> None:
        current = int(now // self.window_s)
        for src in [s for s, w in self._hits.items() if max(w) <= current - self.k]:
            del self._hits[src]


class DetectionPipeline:
    def __init__(self, detector: Detector, audit: AuditLog, mitigator: Mitigator, config: PipelineConfig = PipelineConfig()):
        self.detector, self.audit, self.mitigator, self.config = detector, audit, mitigator, config
        self.src_rule = SlidingWindowRateRule(config.src_max_pps, config.window_s)
        self.dst_rule = SlidingWindowRateRule(config.dst_max_pps, config.window_s)
        self.syn_rule = SlidingWindowRateRule(config.syn_max_pps, config.window_s)
        self.gate = MitigationGate(config.persistence_windows, config.persistence_window_s, config.persistence_min_packets)
        self._lock = threading.Lock()  # rules and the per-batch policy are stateful
        self._rule_clock = 0.0  # never moves backwards, so a late or out-of-order batch cannot break the rules

    def process(self, flows: pd.DataFrame) -> dict:
        """Score a batch of flows (ddosguard.flows schema). Returns a summary with alerts and mitigations."""
        if flows.empty:
            return {"flows": 0, "flagged": 0, "layer_counts": {}, "inference_seconds": 0.0, "shadow_alerts": 0,
                    "alerts": [], "mitigations": []}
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
                share = min(1.0, self.config.window_s * 1e6 / max(float(row["Flow Duration"]), 1.0))
                in_window = math.ceil(packets * share)  # packets this flow sent inside the rule window
                layers = []
                if probs[i] >= threshold:
                    layers.append("ml")
                    self.gate.record(row["src_ip"], ts, packets)
                one_way = row["Total Backward Packets"] < self.config.one_way_max_bwd_ratio * row["Total Fwd Packets"]
                if self.src_rule.observe(row["src_ip"], ts, in_window if one_way else 0):
                    layers.append("src_rate")
                if self.syn_rule.observe(row["src_ip"], ts, math.ceil(int(row.get("syn_only_packets", 0) or 0) * share)):
                    layers.append("syn_rate")
                if self.dst_rule.observe(row["dst_ip"], ts, in_window):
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
            for rule in (self.src_rule, self.dst_rule, self.syn_rule):
                rule.evict_idle(self._rule_clock)

            out_alerts, mitigations, shadow = [], [], 0
            for a in alerts.values():
                best = a.pop("_best")
                alert = {
                    **a, "layers": sorted(a["layers"]), "dst": sorted(a["dst"])[:10], "families": dict(a["families"]),
                    "max_probability": round(a["max_probability"], 4),
                    "reasons": self.detector.explain(x[best], 3) if a["max_probability"] >= threshold else [],
                }
                rules = [r for r in ("src_rate", "syn_rate") if r in alert["layers"]]
                if rules:
                    alert["action"], why = "block", "+".join(rules)
                elif "ml" in alert["layers"] and self.gate.persistent(a["src_ip"]):
                    alert["action"], why = "block", f"ml persistent {self.config.persistence_windows} windows"
                elif "ml" in alert["layers"]:
                    alert["action"], why = "shadow_alert", None
                    shadow += 1
                else:
                    alert["action"], why = "alert", None
                self.audit.append("shadow_alert" if alert["action"] == "shadow_alert" else "detection", alert)
                out_alerts.append(alert)
                if why:
                    d = self.mitigator.block(a["src_ip"], why)
                    if d.action != "already-blocked":
                        self.audit.append("mitigation", asdict(d) | {"mode": self.mitigator.mode})
                    mitigations.append(asdict(d))
            self.gate.evict_idle(self._rule_clock)
        return {"flows": len(flows), "flagged": flagged, "layer_counts": dict(layer_counts),
                "inference_seconds": inference_seconds, "shadow_alerts": shadow, "alerts": out_alerts,
                "mitigations": mitigations}

    def expire(self) -> list[str]:
        gone = self.mitigator.expire()
        for ip in gone:
            self.audit.append("mitigation_expired", {"ip": ip, "mode": self.mitigator.mode})
        return gone
