import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from conftest import FLOOD_SRC
from ddosguard.api import Settings, create_app
from ddosguard.features import BASE_FEATURES
from ddosguard.flows import flows_from_pcap
from ddosguard.mitigation import Mitigator
from ddosguard.pipeline import PipelineConfig

KEY = "k" * 40
MODELS = Path(__file__).parents[1] / "models"
SAMPLE = Path(__file__).parent / "data" / "sample.pcap"


def make_client(tmp_path, **overrides) -> TestClient:
    s = Settings(api_key=KEY, audit_db=str(tmp_path / "audit.db"), model_dir=str(MODELS),
                 pipeline=PipelineConfig(src_max_pps=1000, window_s=1.0), **overrides)
    app = create_app(s, mitigator=Mitigator("dry-run", ttl_s=60, include_host_addresses=False))
    return TestClient(app, raise_server_exceptions=False)


@pytest.fixture
def client(tmp_path):
    with make_client(tmp_path) as c:
        yield c


H = {"X-API-Key": KEY}


def flow_json(**feature_overrides):
    row = flows_from_pcap(SAMPLE).iloc[0].to_dict()
    feats = {f: float(row[f]) for f in BASE_FEATURES} | feature_overrides
    return {"src_ip": row["src_ip"], "dst_ip": row["dst_ip"], "src_port": int(row["src_port"]),
            "dst_port": int(row["dst_port"]), "first_seen_us": int(row["first_seen_us"]),
            "last_seen_us": int(row["last_seen_us"]), "features": feats}


def test_health_needs_no_key(client):
    assert client.get("/health").json() == {"status": "ok"}


@pytest.mark.parametrize("headers", [{}, {"X-API-Key": "wrong"}, {"X-API-Key": KEY + "x"}, {"X-API-Key": KEY[:-1]}])
def test_bad_or_missing_key_is_rejected(client, headers):
    r = client.get("/v1/mitigations", headers=headers)
    assert r.status_code == 401 and r.json() == {"detail": "invalid or missing API key"}


def test_short_api_key_refuses_to_start(tmp_path):
    with pytest.raises(RuntimeError):
        create_app(Settings(api_key="short", audit_db=str(tmp_path / "a.db"), model_dir=str(MODELS)))


def test_valid_flow_is_scored(client):
    r = client.post("/v1/flows", headers=H, json={"flows": [flow_json()]})
    assert r.status_code == 200 and r.json()["flows"] == 1


@pytest.mark.parametrize("bad", ["NaN", "Infinity", "-Infinity", "-1"])
def test_nan_inf_and_negative_features_are_rejected(client, bad):
    body = json.dumps({"flows": [flow_json()]}).replace('"Flow Duration": 42000.0', f'"Flow Duration": {bad}')
    assert bad in body
    r = client.post("/v1/flows", headers=H | {"Content-Type": "application/json"}, content=body)
    assert r.status_code == 422
    assert bad not in r.text  # the submitted value is never echoed back


def test_unknown_field_bad_ip_and_too_many_flows_are_rejected(client):
    f = flow_json()
    assert client.post("/v1/flows", headers=H, json={"flows": [f | {"extra": 1}]}).status_code == 422
    assert client.post("/v1/flows", headers=H, json={"flows": [f | {"src_ip": "1.2.3.4; drop"}]}).status_code == 422
    assert client.post("/v1/flows", headers=H, json={"flows": [f] * 1001}).status_code == 422
    assert client.post("/v1/flows", headers=H, json={"flows": [f | {"last_seen_us": 0}]}).status_code == 422


def test_pcap_upload_runs_dual_layer_pipeline(client, syn_flood_pcap):
    r = client.post("/v1/pcap", headers=H, content=syn_flood_pcap.read_bytes())
    body = r.json()
    assert r.status_code == 200 and body["flows"] == 1000
    assert any(m["ip"] == FLOOD_SRC and m["action"] == "dry-run" for m in body["mitigations"])
    assert FLOOD_SRC in client.get("/v1/mitigations", headers=H).json()["active"]
    v = client.get("/v1/audit/verify", headers=H).json()
    assert v["ok"] and v["entries"] >= 3  # service_start, detection, mitigation


def test_non_pcap_upload_is_a_clean_400(client):
    r = client.post("/v1/pcap", headers=H, content=b"MZ not a pcap")
    assert r.status_code == 400 and r.json() == {"detail": "not a supported pcap file"}


def test_oversized_and_unsized_bodies_are_refused_before_parsing(tmp_path):
    with make_client(tmp_path, max_body_bytes=1000) as c:
        assert c.post("/v1/pcap", headers=H, content=b"x" * 2000).status_code == 413

        def chunks():
            yield b"x"
        assert c.post("/v1/pcap", headers=H, content=chunks()).status_code == 411


def test_rate_limit_applies_before_auth_and_inference(tmp_path):
    with make_client(tmp_path, requests_per_minute=3) as c:
        codes = [c.get("/v1/mitigations", headers=H).status_code for _ in range(5)]
    assert codes == [200, 200, 200, 429, 429]


def test_internal_errors_are_sanitized(tmp_path):
    with make_client(tmp_path) as c:
        def boom(_):
            raise RuntimeError("secret path C:/internal/db and stack detail")
        c.app.state.pipeline.process = boom
        r = c.post("/v1/flows", headers=H, json={"flows": [flow_json()]})
    assert r.status_code == 500
    assert r.json()["detail"] == "internal error" and "secret" not in r.text and len(r.json()["request_id"]) == 12


def test_audit_listing_is_paged(client, syn_flood_pcap):
    client.post("/v1/pcap", headers=H, content=syn_flood_pcap.read_bytes())
    first = client.get("/v1/audit?limit=1", headers=H).json()["entries"]
    assert [e["seq"] for e in first] == [1]
    assert client.get("/v1/audit?limit=9999", headers=H).status_code == 422


def test_metrics_count_flows_layers_and_audit_height(client, syn_flood_pcap):
    before = client.get("/metrics").text
    assert 'ddosguard_detections_total{layer="src_rate"} 0.0' in before
    client.post("/v1/pcap", headers=H, content=syn_flood_pcap.read_bytes())
    text = client.get("/metrics").text
    assert "ddosguard_flows_inspected_total 1000.0" in text
    assert 'ddosguard_detections_total{layer="src_rate"}' in text and 'layer="src_rate"} 0.0' not in text
    assert 'ddosguard_mitigations_total{action="dry-run"} 1.0' in text
    assert "ddosguard_mitigations_active 1.0" in text
    assert "ddosguard_inference_seconds_count 1.0" in text
    head = client.get("/v1/audit/verify", headers=H).json()["head_seq"]
    assert f"ddosguard_audit_head_seq {float(head)}" in text


def test_signing_key_signs_audit_entries_and_bad_key_refuses_startup(tmp_path):
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    hex_key = key.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption()).hex()
    with make_client(tmp_path, audit_signing_key=hex_key) as c:
        c.post("/v1/flows", headers=H, json={"flows": [flow_json()]})
        assert c.app.state.audit.verify(pubkey=key.public_key()).ok
    with pytest.raises(RuntimeError, match="64 hex"):
        create_app(Settings(api_key=KEY, audit_db=str(tmp_path / "x.db"), model_dir=str(MODELS), audit_signing_key="zz"))
