"""Defensive parsing: hostile or odd captures must not crash the extractor or create fake flows."""

from pathlib import Path

import dpkt
import pytest

from ddosguard.flows import ACTIVE_TIMEOUT_US, flows_from_pcap

ETH = dict(src=b"\x02\x00\x00\x00\x00\x01", dst=b"\x02\x00\x00\x00\x00\x02")


def udp_frame(src: bytes, dst: bytes, payload: bytes = b"x" * 10, sport: int = 1111, dport: int = 2222) -> bytes:
    udp = dpkt.udp.UDP(sport=sport, dport=dport, data=payload)
    udp.ulen = len(bytes(udp))
    ip = dpkt.ip.IP(src=src, dst=dst, p=dpkt.ip.IP_PROTO_UDP, data=udp)
    ip.len = len(bytes(ip))
    return bytes(dpkt.ethernet.Ethernet(type=dpkt.ethernet.ETH_TYPE_IP, data=ip, **ETH))


def write(path: Path, frames: list[tuple[float, bytes]], linktype: int = dpkt.pcap.DLT_EN10MB) -> Path:
    with open(path, "wb") as f:
        w = dpkt.pcap.Writer(f, linktype=linktype)
        for ts, buf in frames:
            w.writepkt(buf, ts=ts)
    return path


A, B = b"\x0a\x00\x00\x01", b"\x0a\x00\x00\x02"


def test_garbage_and_truncated_frames_are_skipped(tmp_path):
    good = udp_frame(A, B)
    frames = [(1.0, good), (1.1, b"\x00" * 7), (1.2, good[:20]), (1.3, b"\xff" * 60), (1.4, good)]
    df = flows_from_pcap(write(tmp_path / "x.pcap", frames))
    assert len(df) == 1 and df.iloc[0]["Total Fwd Packets"] == 2


def test_non_ip_frames_are_ignored(tmp_path):
    arp = bytes(dpkt.ethernet.Ethernet(type=dpkt.ethernet.ETH_TYPE_ARP, data=dpkt.arp.ARP(), **ETH))
    assert flows_from_pcap(write(tmp_path / "arp.pcap", [(1.0, arp)])).empty


def test_reply_joins_the_same_flow_as_backward(tmp_path):
    df = flows_from_pcap(write(tmp_path / "bi.pcap", [(1.0, udp_frame(A, B)), (1.5, udp_frame(B, A, b"y" * 30, sport=2222, dport=1111))]))
    row = df.iloc[0]
    assert len(df) == 1 and row["Total Backward Packets"] == 1 and row["Bwd Packets Length Total"] == 30


def test_active_timeout_splits_long_flows(tmp_path):
    t_split = ACTIVE_TIMEOUT_US / 1e6 + 1
    df = flows_from_pcap(write(tmp_path / "long.pcap", [(0.0, udp_frame(A, B)), (t_split, udp_frame(A, B))]))
    assert len(df) == 2


def test_unsupported_link_type_is_an_error(tmp_path):
    with pytest.raises(ValueError, match="link type"):
        flows_from_pcap(write(tmp_path / "wifi.pcap", [(1.0, b"\x00" * 40)], linktype=105))


def test_not_a_pcap_file_is_an_error(tmp_path):
    p = tmp_path / "fake.pcap"
    p.write_bytes(b"MZ\x90\x00 this is not a capture")
    with pytest.raises(ValueError):
        flows_from_pcap(p)


def test_file_shorter_than_a_pcap_header_is_an_error(tmp_path):
    p = tmp_path / "short.pcap"
    p.write_bytes(b"MZ not a pcap")
    with pytest.raises(ValueError, match="not a pcap"):
        flows_from_pcap(p)
