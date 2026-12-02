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
    tmp_path.mkdir(parents=True, exist_ok=True)
    audit = AuditLog(tmp_path / "audit.db")
    mit = Mitigator("dry-run", ttl_s=60, include_host_addresses=False)
    config = PipelineConfig(**({"src_max_pps": 1000, "dst_max_pps": 100_000, "syn_max_pps": 1_000_000, "window_s": 1.0} | cfg))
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


def test_single_window_ml_hit_is_a_shadow_alert_never_a_block(tmp_path, detector):
    pipe, audit, mit = make_pipeline(tmp_path, detector, src_max_pps=1_000_000)
    out = pipe.process(flows_from_pcap(SAMPLE))
    ml_alerts = [a for a in out["alerts"] if "ml" in a["layers"]]
    assert ml_alerts and all(a["action"] == "shadow_alert" and len(a["reasons"]) == 3 for a in ml_alerts)
    assert out["shadow_alerts"] == len(ml_alerts) and out["mitigations"] == [] and mit.active() == {}
    assert "shadow_alert" in [e["event"] for e in audit.entries()]


def _udp_flood_in_windows(windows: list[int], window_s: float = 5.0):
    """The sample pcap's UDP flood flow (model p = 1.0), repeated once per given window index."""
    flood = flows_from_pcap(SAMPLE).query("dst_port == 9999")
    rows = []
    for w in windows:
        r = flood.copy()
        r[["first_seen_us", "last_seen_us"]] = int((w * window_s + 1) * 1e6)
        rows.append(r)
    return rows


def test_ml_only_source_is_blocked_after_three_consecutive_windows(tmp_path, detector):
    pipe, audit, mit = make_pipeline(tmp_path, detector, src_max_pps=1_000_000)
    actions = [pipe.process(batch)["alerts"][0]["action"] for batch in _udp_flood_in_windows([10, 11, 12])]
    assert actions == ["shadow_alert", "shadow_alert", "block"]
    assert "10.2.0.9" in mit.active()


def test_gap_or_low_volume_never_reaches_persistence(tmp_path, detector):
    pipe, _, mit = make_pipeline(tmp_path, detector, src_max_pps=1_000_000)
    for batch in _udp_flood_in_windows([10, 11, 13]):  # window 12 missing: not consecutive
        pipe.process(batch)
    assert mit.active() == {}
    pipe2, _, mit2 = make_pipeline(tmp_path / "b", detector, src_max_pps=1_000_000, persistence_min_packets=10_000)
    for batch in _udp_flood_in_windows([10, 11, 12]):  # 3 x 300 packets < 10,000 floor
        pipe2.process(batch)
    assert mit2.active() == {}


def test_syn_rate_rule_corroborates_and_blocks(tmp_path, detector, syn_flood_pcap):
    pipe, _, mit = make_pipeline(tmp_path, detector, src_max_pps=1_000_000, syn_max_pps=100)
    out = pipe.process(flows_from_pcap(syn_flood_pcap))
    alert = next(a for a in out["alerts"] if a["src_ip"] == FLOOD_SRC)
    assert alert["layers"] == ["syn_rate"] and alert["action"] == "block"
    assert out["mitigations"][0]["reason"] == "syn_rate" and FLOOD_SRC in mit.active()


def test_destination_flood_alone_alerts_but_never_blocks(tmp_path, detector):
    # sample.pcap: 10.0.0.10 receives 51 packets (40 SYNs from 20 spoofed sources + HTTP); no source is loud.
    pipe, _, mit = make_pipeline(tmp_path, detector, src_max_pps=1_000_000, dst_max_pps=20)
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


def test_long_benign_transfer_is_not_mistaken_for_a_burst(tmp_path, detector):
    # One flow of 52,144 packets over 100 s (521 pps) must not trip a 1,000 pps / 10 s source limit.
    flow = flows_from_pcap(SAMPLE).query("dst_port == 9999").copy()
    flow[["Total Fwd Packets", "Flow Duration", "last_seen_us"]] = [52_144, 100_000_000, 200_000_000]
    pipe, _, mit = make_pipeline(tmp_path, detector, window_s=10.0, persistence_windows=99)
    out = pipe.process(flow)
    assert all("src_rate" not in a["layers"] for a in out["alerts"]) and mit.active() == {}


def test_answered_heavy_traffic_never_counts_toward_src_rate(tmp_path, detector):
    # A fast but ACKed transfer (backward/forward = 1.55, like the real 11,418 pps benign flow) is not a flood.
    flow = flows_from_pcap(SAMPLE).query("dst_port == 9999").copy()
    flow[["Total Fwd Packets", "Total Backward Packets", "Flow Duration", "last_seen_us"]] = [20_430, 31_714, 4_566_968, 200_000_000]
    pipe, _, mit = make_pipeline(tmp_path, detector, persistence_windows=99)
    out = pipe.process(flow)
    assert all("src_rate" not in a["layers"] for a in out["alerts"]) and mit.active() == {}
