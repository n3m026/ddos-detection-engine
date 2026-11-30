"""Generate tests/data/sample.pcap: a small, deterministic, synthetic capture.

It is a test fixture for the ingestion pipeline and the parity test. It exists so
those tests run offline and give the same result every time. It is NOT evidence of
detection accuracy: the packets are crafted here, not captured from an attack.

Contents (fixed timestamps, private addresses only):
- benign: one HTTP-like TCP session (handshake, request, 3 response segments, FIN)
- benign: one DNS query/response over UDP
- flood-like: 40 TCP SYN packets from 20 spoofed sources to one web server
- flood-like: 300 UDP packets of 1024 B payload from one source, 0.2 ms apart

Usage: python scripts/make_test_pcap.py [--out tests/data/sample.pcap]
"""

from __future__ import annotations

import argparse
from pathlib import Path

from scapy.all import DNS, DNSQR, DNSRR, IP, TCP, UDP, Ether, Raw, wrpcap

T0 = 1_700_000_000.0  # fixed epoch start, so the file is byte-identical on every run
CLIENT, SERVER, RESOLVER, VICTIM = "10.0.0.2", "10.0.0.10", "10.0.0.53", "10.0.0.20"


def eth():
    return Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")  # fixed MACs: no ARP lookups


def at(pkt, t: float):
    pkt.time = T0 + t
    return pkt


def tcp(src, dst, sport, dport, flags, seq, ack=0, payload=b""):
    p = eth() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack)
    return p / Raw(payload) if payload else p


def http_session():
    c, s = 1000, 5000
    req = b"GET /index.html HTTP/1.1\r\nHost: 10.0.0.10\r\n" + b"X-Pad: " + b"a" * 200 + b"\r\n\r\n"
    body = [b"b" * 1200, b"c" * 1200, b"d" * 600]
    pkts = [
        at(tcp(CLIENT, SERVER, 50000, 80, "S", c), 0.000),
        at(tcp(SERVER, CLIENT, 80, 50000, "SA", s, c + 1), 0.0012),
        at(tcp(CLIENT, SERVER, 50000, 80, "A", c + 1, s + 1), 0.0025),
        at(tcp(CLIENT, SERVER, 50000, 80, "PA", c + 1, s + 1, req), 0.0031),
    ]
    seq, t = s + 1, 0.0150
    for chunk in body:
        pkts.append(at(tcp(SERVER, CLIENT, 80, 50000, "A", seq, c + 1 + len(req), chunk), t))
        seq, t = seq + len(chunk), t + 0.0021
    pkts += [
        at(tcp(CLIENT, SERVER, 50000, 80, "A", c + 1 + len(req), seq), 0.0230),
        at(tcp(CLIENT, SERVER, 50000, 80, "FA", c + 1 + len(req), seq), 0.0400),
        at(tcp(SERVER, CLIENT, 80, 50000, "FA", seq, c + 2 + len(req)), 0.0412),
        at(tcp(CLIENT, SERVER, 50000, 80, "A", c + 2 + len(req), seq + 1), 0.0420),
    ]
    return pkts


def dns_exchange():
    q = eth() / IP(src=CLIENT, dst=RESOLVER) / UDP(sport=53000, dport=53) / DNS(id=7, rd=1, qd=DNSQR(qname="example.org"))
    r = eth() / IP(src=RESOLVER, dst=CLIENT) / UDP(sport=53, dport=53000) / DNS(
        id=7, qr=1, rd=1, ra=1, qd=DNSQR(qname="example.org"), an=DNSRR(rrname="example.org", rdata="10.0.0.80", ttl=300))
    return [at(q, 0.500), at(r, 0.5183)]


def syn_flood():
    pkts = []
    for i in range(40):
        src = f"10.1.0.{1 + i % 20}"
        pkts.append(at(tcp(src, SERVER, 40000 + i % 20, 80, "S", 100_000 + i), 1.000 + i * 0.0005))
    return pkts


def udp_flood():
    payload = bytes(range(256)) * 4  # 1024 B
    return [at(eth() / IP(src="10.2.0.9", dst=VICTIM) / UDP(sport=12345, dport=9999) / Raw(payload), 2.000 + i * 0.0002)
            for i in range(300)]


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=Path("tests/data/sample.pcap"))
    args = ap.parse_args()
    pkts = sorted(http_session() + dns_exchange() + syn_flood() + udp_flood(), key=lambda p: p.time)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(args.out), pkts)
    print(f"wrote {len(pkts)} packets to {args.out}")


if __name__ == "__main__":
    main()
