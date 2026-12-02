"""Bounded flow table: spoofed single-packet floods cannot grow per-flow state without limit."""

import json
import os
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from ddosguard.flows import PRUNE_HIGH, TableStats, iter_flows

_FRAME = bytes.fromhex(
    "020000000002" "020000000001" "0800"            # Ethernet: dst, src, IPv4
    "45000028000000004006" "0000" "0a000000" "0a00000a"  # IPv4: len 40, TCP, src patched below, dst 10.0.0.10
    "0400" "0050" "00000000" "00000000" "5002" "ffff" "0000" "0000"  # TCP SYN to :80
)


def write_spoofed_syns(path: Path, n: int, after_first: list[tuple[float, bytes]] = ()) -> Path:
    """n SYNs, each from a different spoofed source address, so every packet is a new flow.

    `after_first` frames are written right after the first SYN.
    """
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for i in range(n):
            frame = bytearray(_FRAME)
            frame[26:30] = (0x0B000000 + i).to_bytes(4, "big")  # 11.x.x.x, unique per packet
            ts = 1000 + i * 0.00001
            f.write(struct.pack("<IIII", int(ts), int(ts % 1 * 1e6), len(frame), len(frame)) + frame)
            if i == 0:
                for ts2, extra in after_first:
                    f.write(struct.pack("<IIII", int(ts2), int(ts2 % 1 * 1e6), len(extra), len(extra)) + extra)
    return path


def test_table_never_exceeds_cap_and_every_flow_is_still_emitted(tmp_path):
    stats = TableStats()
    records = list(iter_flows(write_spoofed_syns(tmp_path / "s.pcap", 20_000), max_active=1000, stats=stats))
    assert len(records) == 20_000  # eviction frees state, it never drops flows from the output
    assert stats.peak_active <= int(1000 * PRUNE_HIGH) < 1000
    assert stats.pruned > 0


def test_multi_packet_flow_survives_while_single_packet_flows_are_evicted(tmp_path):
    # A two-way conversation that starts first (oldest) must outlive thousands of newer one-packet flows.
    reply = bytearray(_FRAME)
    reply[26:30], reply[30:34] = bytes([10, 0, 0, 10]), bytes([11, 0, 0, 0])  # 10.0.0.10 -> 11.0.0.0
    reply[34:36], reply[36:38] = (80).to_bytes(2, "big"), (1024).to_bytes(2, "big")
    reply[47] = 0x12  # SYN-ACK
    path = write_spoofed_syns(tmp_path / "s.pcap", 5000, after_first=[(1000.000005, bytes(reply))])
    records = {(r["src_ip"], r["dst_ip"]): r for r in iter_flows(path, max_active=100)}
    first = records[("11.0.0.0", "10.0.0.10")]
    assert first["Total Fwd Packets"] == 1 and first["Total Backward Packets"] == 1 and first["syn_to_synack_ratio"] == 1.0


_STRESS = r"""
import json, sys, tracemalloc
from ddosguard.flows import TableStats, iter_flows
stats = TableStats()
tracemalloc.start()
n = sum(1 for _ in iter_flows(sys.argv[1], max_active=10_000, stats=stats))
peak = tracemalloc.get_traced_memory()[1]
tracemalloc.stop()
# Peak RSS of THIS process: VmHWM resets at exec. (ru_maxrss does not: it would report the forking
# pytest parent's peak, which is how the first CI run measured 1,337 MB.)
try:
    with open("/proc/self/status") as f:
        rss_mb = next(int(l.split()[1]) for l in f if l.startswith("VmHWM:")) / 1024
except OSError:
    rss_mb = None
print(json.dumps({"flows": n, "peak_active": stats.peak_active, "pruned": stats.pruned,
                  "python_heap_peak_mb": peak / 2**20, "max_rss_mb": rss_mb}))
"""


@pytest.mark.skipif(os.environ.get("DDOSGUARD_STRESS") != "1", reason="~5 min; set DDOSGUARD_STRESS=1 (CI does)")
def test_500k_spoofed_flows_keep_state_and_memory_bounded(tmp_path):
    path = write_spoofed_syns(tmp_path / "flood.pcap", 500_000)
    out = subprocess.run([sys.executable, "-c", _STRESS, str(path)], capture_output=True, text=True, timeout=600, check=True)
    r = json.loads(out.stdout)
    print(r)
    assert r["flows"] == 500_000
    assert r["peak_active"] <= 9_000  # 90% of the 10,000 cap
    assert r["python_heap_peak_mb"] < 64  # an unbounded table of 500k flows needs well over 1 GB
    if r["max_rss_mb"] is not None:
        assert r["max_rss_mb"] < 512
