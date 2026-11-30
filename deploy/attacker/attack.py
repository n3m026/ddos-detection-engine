"""Lab-only flood generator: fixed hping3 scenarios against one target inside the lab subnet.

Refuses any target outside LAB_SUBNET, and any LAB_SUBNET that is not a private range, so it
cannot be pointed at the internet even by mistake. The lab network is also `internal: true`.

Usage (from the repo root):
    docker compose --profile attack run --rm attacker udp-flood
    docker compose --profile attack run --rm attacker syn-flood
"""

from __future__ import annotations

import ipaddress
import os
# subprocess only runs hping3 with a fixed scenario argument list.
import subprocess  # nosec B404
import sys

SCENARIOS = {
    # One UDP flow: fixed source port (-s/-k), 1024-byte payload, 3000 packets 200 us apart (~5000 pps).
    "udp-flood": ["--udp", "-p", "9999", "-s", "12345", "-k", "-d", "1024", "-i", "u200", "-c", "3000"],
    # One source, incrementing source ports: many tiny SYN flows, ~5000 pps for 1 s.
    "syn-flood": ["-S", "-p", "8000", "-i", "u200", "-c", "5000"],
}


def main(argv: list[str]) -> int:
    if len(argv) != 1 or argv[0] not in SCENARIOS:
        print(f"usage: attack.py {{{'|'.join(SCENARIOS)}}}", file=sys.stderr)
        return 2
    subnet = ipaddress.ip_network(os.environ.get("LAB_SUBNET", "172.28.0.0/24"))
    target = ipaddress.ip_address(os.environ.get("LAB_TARGET", "172.28.0.10"))
    if not subnet.is_private or target not in subnet or target in (subnet.network_address, subnet.broadcast_address):
        print(f"refusing: target {target} must be a host inside private lab subnet {subnet}", file=sys.stderr)
        return 2
    cmd = ["hping3", *SCENARIOS[argv[0]], str(target)]
    print("running:", " ".join(cmd), flush=True)
    # hping3 exits 1 when no replies arrive, which is normal for a flood; only report crashes.
    rc = subprocess.run(cmd, check=False).returncode  # nosec B603
    return 0 if rc in (0, 1) else rc


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
