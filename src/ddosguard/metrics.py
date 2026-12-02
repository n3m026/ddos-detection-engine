"""Prometheus metrics for the detection service (one registry per app instance)."""

from __future__ import annotations

from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram, generate_latest

from ddosguard.audit import AuditLog
from ddosguard.mitigation import Mitigator


class Metrics:
    def __init__(self, audit: AuditLog, mitigator: Mitigator):
        self.registry = r = CollectorRegistry()
        self.flows = Counter("ddosguard_flows_inspected", "Flows scored by the pipeline", registry=r)
        self.detections = Counter("ddosguard_detections", "Flagged flows by detection layer", ["layer"], registry=r)
        self.mitigations = Counter("ddosguard_mitigations", "Mitigation decisions by action", ["action"], registry=r)
        self.shadow = Counter("ddosguard_shadow_alerts", "Model-only alerts the gate did not act on", registry=r)
        self.expired = Counter("ddosguard_mitigations_expired", "Blocks removed after their TTL", registry=r)
        self.inference = Histogram(
            "ddosguard_inference_seconds", "ONNX inference time per scored batch", registry=r,
            buckets=(0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 1.0),
        )
        Gauge("ddosguard_mitigations_active", "Currently active blocks", registry=r).set_function(
            lambda: len(mitigator.active()))
        Gauge("ddosguard_circuit_breaker_open", "1 while automated blocking is suspended", registry=r).set_function(
            lambda: float(mitigator.breaker_open()))
        Gauge("ddosguard_audit_head_seq", "Sequence number of the newest audit entry", registry=r).set_function(
            lambda: audit.head()[0])
        for layer in ("ml", "src_rate", "syn_rate", "dst_rate"):
            self.detections.labels(layer)  # export zero-valued series so dashboards show them before any attack

    def record(self, result: dict) -> None:
        self.flows.inc(result["flows"])
        self.shadow.inc(result.get("shadow_alerts", 0))
        for layer, n in result["layer_counts"].items():
            self.detections.labels(layer).inc(n)
        for m in result["mitigations"]:
            self.mitigations.labels(m["action"]).inc()
        if result["flows"]:
            self.inference.observe(result["inference_seconds"])

    def render(self) -> bytes:
        return generate_latest(self.registry)
