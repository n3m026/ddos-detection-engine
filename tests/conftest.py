from pathlib import Path

import dpkt
import pytest

ETH = dict(src=b"\x02\x00\x00\x00\x00\x01", dst=b"\x02\x00\x00\x00\x00\x02")
FLOOD_SRC = "10.9.0.66"


def _syn(src: bytes, dst: bytes, sport: int, seq: int) -> bytes:
    tcp = dpkt.tcp.TCP(sport=sport, dport=80, flags=dpkt.tcp.TH_SYN, seq=seq)
    tcp.off = 5
    ip = dpkt.ip.IP(src=src, dst=dst, p=dpkt.ip.IP_PROTO_TCP, data=tcp)
    ip.len = len(bytes(ip))
    return bytes(dpkt.ethernet.Ethernet(type=dpkt.ethernet.ETH_TYPE_IP, data=ip, **ETH))


@pytest.fixture
def syn_flood_pcap(tmp_path: Path) -> Path:
    """One source, 3000 SYNs to 10.0.0.10:80 in 0.6 s (5000 pps), cycling 1000 source ports.

    Crafted test input (like hping3 -S --flood without --rand-source), not a captured attack.
    """
    path = tmp_path / "syn_flood.pcap"
    src, dst = bytes([10, 9, 0, 66]), bytes([10, 0, 0, 10])
    with open(path, "wb") as f:
        w = dpkt.pcap.Writer(f)
        for i in range(3000):
            w.writepkt(_syn(src, dst, 1024 + i % 1000, i), ts=100.0 + i * 0.0002)
    return path
