"""Parity: ddosguard.flows against an independent packet-level reference.

The reference parses the same pcap with scapy (not dpkt), groups packets per flow,
and computes every CIC base feature with numpy (std with ddof=1, times in integer
microseconds). Both implementations must agree on every feature of every flow.
"""

from pathlib import Path

import numpy as np
import pytest

from ddosguard.features import BASE_FEATURES, FEATURE_UNITS, MODEL_FEATURES, model_matrix
from ddosguard.flows import META_COLUMNS, TCP_COLUMNS, flows_from_pcap

scapy_all = pytest.importorskip("scapy.all")
PCAP = Path(__file__).parent / "data" / "sample.pcap"


def _stats(v):
    v = np.asarray(v, dtype=float)
    if len(v) == 0:
        return 0.0, 0.0, 0.0, 0.0
    return v.mean(), (v.std(ddof=1) if len(v) > 1 else 0.0), v.max(), v.min()


def reference_flows(path: Path) -> dict[tuple, dict]:
    groups: dict[tuple, list] = {}
    for p in scapy_all.rdpcap(str(path)):
        ip = p[scapy_all.IP]
        l4 = ip.payload
        sport, dport = (l4.sport, l4.dport) if isinstance(l4, (scapy_all.TCP, scapy_all.UDP)) else (0, 0)
        if isinstance(l4, scapy_all.TCP):
            payload = ip.len - ip.ihl * 4 - l4.dataofs * 4
        elif isinstance(l4, scapy_all.UDP):
            payload = l4.len - 8
        else:
            payload = ip.len - ip.ihl * 4
        key = (ip.src, ip.dst, sport, dport, ip.proto)
        rev = (ip.dst, ip.src, dport, sport, ip.proto)
        k = key if key in groups or rev not in groups else rev
        flags = int(l4.flags) if isinstance(l4, scapy_all.TCP) else 0
        groups.setdefault(k, []).append((round(float(p.time) * 1e6), payload, k == key, flags))

    out = {}
    for key, pkts in groups.items():
        ts = np.array([t for t, _, _, _ in pkts])
        fwd = [(t, s) for t, s, f, _ in pkts if f]
        bwd = [(t, s) for t, s, f, _ in pkts if not f]
        fl = [x for _, _, _, x in pkts]
        syn_only = sum(1 for x in fl if x & 0x02 and not x & 0x10)
        synack = sum(1 for x in fl if x & 0x02 and x & 0x10)
        r = {"Protocol": key[4], "Flow Duration": ts[-1] - ts[0],
             "Total Fwd Packets": len(fwd), "Total Backward Packets": len(bwd),
             "Fwd Packets Length Total": sum(s for _, s in fwd), "Bwd Packets Length Total": sum(s for _, s in bwd)}
        for name, sizes in (("Fwd", [s for _, s in fwd]), ("Bwd", [s for _, s in bwd])):
            m, sd, mx, mn = _stats(sizes)
            r |= {f"{name} Packet Length Max": mx, f"{name} Packet Length Min": mn,
                  f"{name} Packet Length Mean": m, f"{name} Packet Length Std": sd}
        m, sd, mx, mn = _stats([s for _, s, _, _ in pkts])
        r |= {"Packet Length Min": mn, "Packet Length Max": mx, "Packet Length Mean": m, "Packet Length Std": sd}
        m, sd, mx, mn = _stats(np.diff(ts))
        r |= {"Flow IAT Mean": m, "Flow IAT Std": sd, "Flow IAT Max": mx, "Flow IAT Min": mn}
        for name, side in (("Fwd", fwd), ("Bwd", bwd)):
            t = np.array([x for x, _ in side])
            m, sd, mx, mn = _stats(np.diff(t))
            r |= {f"{name} IAT Total": (t[-1] - t[0]) if len(t) else 0, f"{name} IAT Mean": m,
                  f"{name} IAT Std": sd, f"{name} IAT Max": mx, f"{name} IAT Min": mn}
        r |= {"syn_only_packets": syn_only, "syn_only_ratio": syn_only / len(pkts),
              "syn_to_synack_ratio": syn_only / max(synack, 1),
              "ack_ratio": sum(1 for x in fl if x & 0x10 and not x & 0x02) / len(pkts),
              "rst_ratio": sum(1 for x in fl if x & 0x04) / len(pkts)}
        out[key] = r
    return out


@pytest.fixture(scope="module")
def extracted():
    return flows_from_pcap(PCAP)


def test_schema_order_is_meta_then_base_features(extracted):
    assert list(extracted.columns) == [*META_COLUMNS, *BASE_FEATURES, *TCP_COLUMNS]
    assert list(FEATURE_UNITS) == list(BASE_FEATURES) == list(MODEL_FEATURES[: len(BASE_FEATURES)])


def test_every_feature_matches_the_reference(extracted):
    ref = reference_flows(PCAP)
    assert len(extracted) == len(ref)
    for row in extracted.to_dict("records"):
        key = (row["src_ip"], row["dst_ip"], row["src_port"], row["dst_port"], row["Protocol"])
        expected = ref[key]
        for f in (*BASE_FEATURES, *TCP_COLUMNS):
            assert row[f] == pytest.approx(expected[f], rel=1e-9, abs=1e-6), f"{key} {f}"


def _flow(df, dst_port, src_ip=None):
    rows = df[(df.dst_port == dst_port) & ((df.src_ip == src_ip) if src_ip else True)]
    assert len(rows) == 1
    return rows.iloc[0]


def test_units_are_microseconds_and_payload_bytes(extracted):
    # Values fixed by scripts/make_test_pcap.py.
    http = _flow(extracted, 80, "10.0.0.2")
    assert http["Flow Duration"] == 42_000  # 42 ms session -> 42000 us, not 42
    assert http["Bwd Packets Length Total"] == 3000  # 1200 + 1200 + 600 payload, headers excluded
    flood = _flow(extracted, 9999)
    assert flood["Flow IAT Min"] == flood["Flow IAT Max"] == 200  # 0.2 ms gaps survive (NFStream gave 0/1 ms)
    assert flood["Flow Duration"] == 299 * 200
    assert flood["Fwd Packet Length Mean"] == 1024


def test_model_matrix_is_finite_non_negative_and_43_wide(extracted):
    x = model_matrix(extracted)
    assert x.shape == (len(extracted), len(MODEL_FEATURES)) == (len(extracted), 43)
    assert np.isfinite(x).all() and (x >= 0).all()


def test_tcp_flag_ratios_separate_syn_flood_from_handshake(extracted):
    flood = extracted[extracted.src_ip.str.startswith("10.1.0.")]  # spoofed SYN-only sources
    assert (flood["syn_only_ratio"] == 1.0).all() and (flood["syn_to_synack_ratio"] == 2.0).all()
    http = _flow(extracted, 80, "10.0.0.2")
    assert http["syn_only_packets"] == 1 and http["syn_to_synack_ratio"] == 1.0  # SYN answered by SYN-ACK
