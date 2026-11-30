from pathlib import Path

import pytest

from conftest import FLOOD_SRC
from ddosguard.audit import AuditLog
from ddosguard.features import model_matrix
from ddosguard.flows import flows_from_pcap
from ddosguard.mitigation import Mitigator
from ddosguard.model import Detector
from ddosguard.pipeline import DetectionPipeline, PipelineConfig

MODELS = Path(__file__).parents[1] / "models"
SAMPLE = Path(__file__).parent / "data" / "sample.pcap"


@pytest.fixture(scope="module")
def detector():
    return Detector(MODELS)


def make_pipeline(tmp_path, detector, **cfg):
    audit = AuditLog(tmp_path / "audit.db")
    mit = Mitigator("dry-run", ttl_s=60, include_host_addresses=False)
    config = PipelineConfig(**({"src_max_pps": 1000, "dst_max_pps": 100_000, "window_s": 1.0} | cfg))
    return DetectionPipeline(detector, audit, mit, config), audit, mit


def test_syn_flood_missed_by_ml_is_caught_logged_and_mitigated_by_rate_rule(tmp_path, detector, syn_flood_pcap):
    flows = flows_from_pcap(syn_flood_pcap)
    p = detector.attack_probability(model_matrix(flows))
    assert (p < detector.threshold).all(), "precondition: the model misses this SYN flood"

    pipe, audit, mit = make_pipeline(tmp_path, detector)
    out = pipe.process(flows)

    alert = next(a for a in out["alerts"] if a["src_ip"] == FLOOD_SRC)
    assert alert["layers"] == ["src_rate"] and alert["reasons"] == []
    assert out["mitigations"] == [{**out["mitigations"][0], "ip": FLOOD_SRC, "action": "dry-run", "reason": "src_rate"}]
    assert FLOOD_SRC in mit.active()

    events = [e["event"] for e in audit.entries()]
    assert events == ["detection", "mitigation"]
    assert audit.verify().ok


def test_below_rate_limit_and_ml_negative_means_no_alert(tmp_path, detector, syn_flood_pcap):
    pipe, audit, mit = make_pipeline(tmp_path, detector, src_max_pps=1_000_000)
    out = pipe.process(flows_from_pcap(syn_flood_pcap))
    assert out["flagged"] == 0 and out["alerts"] == [] and mit.active() == {}
    assert audit.entries() == []


def test_ml_positive_alerts_with_shap_but_blocks_only_when_very_confident(tmp_path, detector):
    flows = flows_from_pcap(SAMPLE)
    pipe, audit, mit = make_pipeline(tmp_path, detector, src_max_pps=1_000_000, ml_block_threshold=1.01)
    out = pipe.process(flows)
    ml_alerts = [a for a in out["alerts"] if "ml" in a["layers"]]
    assert ml_alerts and all(len(a["reasons"]) == 3 for a in ml_alerts)
    assert out["mitigations"] == [] and mit.active() == {}  # alert only: p never reaches 1.01


def test_destination_flood_alone_alerts_but_never_blocks(tmp_path, detector):
    # sample.pcap: 10.0.0.10 receives 51 packets (40 SYNs from 20 spoofed sources + HTTP); no source is loud.
    pipe, _, mit = make_pipeline(tmp_path, detector, src_max_pps=1_000_000, dst_max_pps=20, ml_block_threshold=1.01)
    out = pipe.process(flows_from_pcap(SAMPLE))
    assert any(a["layers"] == ["dst_rate"] for a in out["alerts"])
    assert mit.active() == {}


def test_expiry_is_audited(tmp_path, detector, syn_flood_pcap):
    pipe, audit, mit = make_pipeline(tmp_path, detector)
    pipe.process(flows_from_pcap(syn_flood_pcap))
    mit._active = {ip: 0.0 for ip in mit._active}  # force TTL to have passed
    assert pipe.expire() == [FLOOD_SRC]
    assert audit.entries()[-1]["event"] == "mitigation_expired" and audit.verify().ok


def test_out_of_order_batches_do_not_crash(tmp_path, detector, syn_flood_pcap):
    pipe, _, _ = make_pipeline(tmp_path, detector)
    flows = flows_from_pcap(syn_flood_pcap)
    pipe.process(flows)
    late = flows.copy()
    late[["first_seen_us", "last_seen_us"]] -= 50_000_000  # 50 s older than what was already seen
    pipe.process(late)
