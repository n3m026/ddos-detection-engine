"""Packet capture -> bidirectional flows -> the 32 CIC base features, at microsecond precision.

Why not NFStream: its per-packet timestamps are whole milliseconds. On a UDP flood with
0.2 ms gaps it reports IAT min 0, max 1 and std 0.40 ms where the truth is 0.2, 0.2 and 0.
The training data (CICFlowMeter) is in microseconds, and floods are where gaps under
1 ms happen. This module keeps integer microseconds end to end.

Definitions (CICFlowMeter's, as used in CIC-DDoS2019):
- A flow is one 5-tuple in both directions. Forward is the direction of its first packet.
- Packet length is the transport payload: TCP/UDP header lengths are subtracted from the
  IP length, so snaplen truncation and Ethernet padding do not change it.
- std is the sample std (n-1), and 0 for fewer than 2 values. Every statistic over an
  empty set is 0.
- A flow ends when a packet arrives more than 120 s after the flow's first packet (CIC's
  flow timeout), or when the capture ends.

Not replicated: CICFlowMeter's TCP FIN/RST flow termination. Long TCP sessions with
several FINs can split differently. See ARCHITECTURE.md.

TCP_COLUMNS (flag ratios) are NOT model features: the CIC training data has broken flag
columns, so the model could never learn them. They feed the deterministic syn_rate rule.

The active flow table is bounded (Suricata flow.memcap style): once it reaches 90% of
max_active, prune_flows evicts down to 75%. Evicted flows are still emitted as records, so
rate rules keep seeing spoofed floods; only their per-flow state is freed early.
"""

from __future__ import annotations

import ipaddress
import math
import os
import struct
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

import dpkt
import pandas as pd

from ddosguard.features import BASE_FEATURES

ACTIVE_TIMEOUT_US = 120_000_000
META_COLUMNS = ("src_ip", "dst_ip", "src_port", "dst_port", "first_seen_us", "last_seen_us")
TCP_COLUMNS = ("syn_only_packets", "syn_only_ratio", "syn_to_synack_ratio", "ack_ratio", "rst_ratio")
MAX_ACTIVE_FLOWS = int(os.environ.get("DDOSGUARD_MAX_ACTIVE_FLOWS", "100000"))
PRUNE_HIGH, PRUNE_LOW = 0.90, 0.75

_DLT_EN10MB, _DLT_RAW, _DLT_RAW_ALT, _DLT_LINUX_SLL = 1, 101, 12, 113
_SUPPORTED_DLT = (_DLT_EN10MB, _DLT_RAW, _DLT_RAW_ALT, _DLT_LINUX_SLL)


@dataclass
class Stats:
    """Running count/mean/sample-std/min/max (Welford), O(1) memory."""

    n: int = 0
    mean: float = 0.0
    m2: float = 0.0
    lo: float = 0.0
    hi: float = 0.0

    def add(self, x: float) -> None:
        self.n += 1
        if self.n == 1:
            self.lo = self.hi = x
        else:
            self.lo, self.hi = min(self.lo, x), max(self.hi, x)
        d = x - self.mean
        self.mean += d / self.n
        self.m2 += d * (x - self.mean)

    @property
    def std(self) -> float:
        return math.sqrt(self.m2 / (self.n - 1)) if self.n > 1 else 0.0

    @property
    def total(self) -> float:
        return self.mean * self.n


@dataclass
class Flow:
    key: tuple  # (src_ip, dst_ip, src_port, dst_port, proto) of the first packet
    first_us: int
    last_us: int = 0
    fwd_last_us: int | None = None
    bwd_last_us: int | None = None
    fwd_first_us: int | None = None
    bwd_first_us: int | None = None
    fwd_bytes: int = 0
    bwd_bytes: int = 0
    size: Stats = field(default_factory=Stats)
    fwd_size: Stats = field(default_factory=Stats)
    bwd_size: Stats = field(default_factory=Stats)
    iat: Stats = field(default_factory=Stats)
    fwd_iat: Stats = field(default_factory=Stats)
    bwd_iat: Stats = field(default_factory=Stats)
    syn_only: int = 0
    synack: int = 0
    ack: int = 0
    rst: int = 0

    def add(self, ts_us: int, payload: int, forward: bool, flags: int = 0) -> None:
        if flags & dpkt.tcp.TH_SYN:
            if flags & dpkt.tcp.TH_ACK:
                self.synack += 1
            else:
                self.syn_only += 1
        elif flags & dpkt.tcp.TH_ACK:
            self.ack += 1
        if flags & dpkt.tcp.TH_RST:
            self.rst += 1
        if self.size.n:
            self.iat.add(ts_us - self.last_us)
        self.last_us = ts_us
        self.size.add(payload)
        if forward:
            if self.fwd_last_us is not None:
                self.fwd_iat.add(ts_us - self.fwd_last_us)
            else:
                self.fwd_first_us = ts_us
            self.fwd_last_us = ts_us
            self.fwd_size.add(payload)
            self.fwd_bytes += payload
        else:
            if self.bwd_last_us is not None:
                self.bwd_iat.add(ts_us - self.bwd_last_us)
            else:
                self.bwd_first_us = ts_us
            self.bwd_last_us = ts_us
            self.bwd_size.add(payload)
            self.bwd_bytes += payload

    def record(self) -> dict:
        src, dst, sport, dport, proto = self.key
        f, b = self.fwd_size, self.bwd_size

        def five(s: Stats):
            return s.mean, s.std, s.hi, s.lo

        r = {
            "Protocol": proto,
            "Flow Duration": self.last_us - self.first_us,
            "Total Fwd Packets": f.n,
            "Total Backward Packets": b.n,
            "Fwd Packets Length Total": self.fwd_bytes,
            "Bwd Packets Length Total": self.bwd_bytes,
            "Fwd Packet Length Max": f.hi, "Fwd Packet Length Min": f.lo,
            "Fwd Packet Length Mean": f.mean, "Fwd Packet Length Std": f.std,
            "Bwd Packet Length Max": b.hi, "Bwd Packet Length Min": b.lo,
            "Bwd Packet Length Mean": b.mean, "Bwd Packet Length Std": b.std,
            "Packet Length Min": self.size.lo, "Packet Length Max": self.size.hi,
            "Packet Length Mean": self.size.mean, "Packet Length Std": self.size.std,
        }
        r["Flow IAT Mean"], r["Flow IAT Std"], r["Flow IAT Max"], r["Flow IAT Min"] = five(self.iat)
        r["Fwd IAT Total"] = (self.fwd_last_us - self.fwd_first_us) if f.n else 0
        r["Fwd IAT Mean"], r["Fwd IAT Std"], r["Fwd IAT Max"], r["Fwd IAT Min"] = five(self.fwd_iat)
        r["Bwd IAT Total"] = (self.bwd_last_us - self.bwd_first_us) if b.n else 0
        r["Bwd IAT Mean"], r["Bwd IAT Std"], r["Bwd IAT Max"], r["Bwd IAT Min"] = five(self.bwd_iat)
        meta = {"src_ip": src, "dst_ip": dst, "src_port": sport, "dst_port": dport,
                "first_seen_us": self.first_us, "last_seen_us": self.last_us}
        n = self.size.n
        tcp = {"syn_only_packets": self.syn_only, "syn_only_ratio": self.syn_only / n,
               "syn_to_synack_ratio": self.syn_only / max(self.synack, 1), "ack_ratio": self.ack / n,
               "rst_ratio": self.rst / n}
        return meta | {k: r[k] for k in BASE_FEATURES} | tcp


def _ip_layer(buf: bytes, datalink: int):
    if datalink == _DLT_EN10MB:
        ip = dpkt.ethernet.Ethernet(buf).data
    elif datalink == _DLT_LINUX_SLL:
        ip = dpkt.sll.SLL(buf).data
    else:
        ip = dpkt.ip.IP(buf) if buf and buf[0] >> 4 == 4 else dpkt.ip6.IP6(buf)
    return ip if isinstance(ip, (dpkt.ip.IP, dpkt.ip6.IP6)) else None


def _parse(ip) -> tuple[str, str, int, int, int, int, int] | None:
    """Return (src, dst, sport, dport, proto, payload_len, tcp_flags), or None for packets to skip."""
    if isinstance(ip, dpkt.ip.IP):
        if ip.offset:
            return None  # non-first fragment: no transport header (shortcut: no reassembly)
        proto, l4_len = ip.p, ip.len - ip.hl * 4
    else:
        proto, l4_len = ip.nxt, ip.plen  # shortcut: IPv6 extension headers are not walked
    src, dst = str(ipaddress.ip_address(ip.src)), str(ipaddress.ip_address(ip.dst))
    l4 = ip.data
    if proto == dpkt.ip.IP_PROTO_TCP and isinstance(l4, dpkt.tcp.TCP):
        return src, dst, l4.sport, l4.dport, proto, max(l4_len - l4.off * 4, 0), l4.flags
    if proto == dpkt.ip.IP_PROTO_UDP and isinstance(l4, dpkt.udp.UDP):
        return src, dst, l4.sport, l4.dport, proto, max(l4.ulen - 8, 0), 0
    return src, dst, 0, 0, proto, max(l4_len, 0), 0


@dataclass
class TableStats:
    peak_active: int = 0
    pruned: int = 0


def prune_flows(active: dict[tuple, Flow], max_active: int) -> list[Flow]:
    """Evict flows until the table holds PRUNE_LOW * max_active entries; return the evicted flows.

    Order: single-packet flows, then one-directional (incomplete) flows, then any flow; oldest
    first within each tier (dict order is creation order). Spoofed floods are mostly the first tier.
    """
    excess = len(active) - int(max_active * PRUNE_LOW)
    victims: dict[tuple, Flow] = {}
    for tier in (lambda f: f.size.n == 1, lambda f: f.bwd_size.n == 0, lambda f: True):
        for key, f in active.items():
            if len(victims) >= excess:
                break
            if key not in victims and tier(f):
                victims[key] = f
    for key in victims:
        del active[key]
    return list(victims.values())


def iter_flows(path: str | Path, max_active: int = MAX_ACTIVE_FLOWS, stats: TableStats | None = None) -> Iterator[dict]:
    """Yield one record per flow (META_COLUMNS, BASE_FEATURES, TCP_COLUMNS) with bounded state."""
    if max_active < 4:
        raise ValueError("max_active must be >= 4")
    high = int(max_active * PRUNE_HIGH)
    stats = stats if stats is not None else TableStats()
    active: dict[tuple, Flow] = {}
    with open(path, "rb") as fh:
        try:
            reader = dpkt.pcap.Reader(fh)
        except (dpkt.UnpackError, ValueError):
            raise ValueError("not a pcap file") from None
        datalink = reader.datalink()
        if datalink not in _SUPPORTED_DLT:
            raise ValueError(f"unsupported pcap link type {datalink}")
        for ts, buf in reader:
            try:
                ip = _ip_layer(buf, datalink)
                parsed = _parse(ip) if ip is not None else None
            except (dpkt.UnpackError, IndexError, ValueError, struct.error):
                continue  # malformed packet: skip it, never crash on hostile input
            if parsed is None:
                continue
            src, dst, sport, dport, proto, payload, flags = parsed
            ts_us = round(ts * 1_000_000)
            fwd_key, bwd_key = (src, dst, sport, dport, proto), (dst, src, dport, sport, proto)
            flow, forward = active.get(fwd_key), True
            if flow is None and (flow := active.get(bwd_key)) is not None:
                forward = False
            if flow is not None and ts_us - flow.first_us > ACTIVE_TIMEOUT_US:
                yield flow.record()
                del active[flow.key]
                flow = None
            if flow is None:
                if len(active) >= high:
                    evicted = prune_flows(active, max_active)
                    stats.pruned += len(evicted)
                    for f in evicted:
                        yield f.record()
                flow, forward = Flow(key=fwd_key, first_us=ts_us), True
                active[fwd_key] = flow
                stats.peak_active = max(stats.peak_active, len(active))
            flow.add(ts_us, payload, forward, flags)
    for f in active.values():
        yield f.record()


def flows_from_pcap(path: str | Path, max_active: int = MAX_ACTIVE_FLOWS) -> pd.DataFrame:
    """Read a pcap and return one row per flow: META_COLUMNS, BASE_FEATURES, then TCP_COLUMNS."""
    return pd.DataFrame(iter_flows(path, max_active), columns=[*META_COLUMNS, *BASE_FEATURES, *TCP_COLUMNS])
