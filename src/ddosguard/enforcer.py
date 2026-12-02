"""Privileged nftables helper: the only ddosguard process that runs `nft`.

Why it exists: Docker grants no ambient capabilities to non-root users, and
no-new-privileges strips file capabilities, so a uid-10001 API cannot hold CAP_NET_ADMIN.
The API runs with no capabilities and asks this helper over a Unix socket instead.

Contract (one JSON line in, one JSON line out, at most MAX_REQUEST bytes):
    {"op": "add", "ip": "203.0.113.7", "ttl_s": 120}   ->  {"ok": true}
    {"op": "delete", "ip": "203.0.113.7"}              ->  {"ok": true}
Anything else gets {"ok": false, "error": "..."}. The helper re-validates everything itself
(op whitelist, ipaddress parsing, protected networks, TTL bounds), so a compromised API can
only add or remove timed blocks of non-protected addresses, never run other nft commands.

Runs as root inside its own container with cap_drop ALL + NET_ADMIN, read_only and
no-new-privileges (docker-compose.nftables.yml). The socket lives on a tmpfs volume shared
only with the API, mode 0660, group 0.

Usage: python -m ddosguard.enforcer   (DDOSGUARD_ENFORCER_SOCKET, DDOSGUARD_PROTECTED_CIDRS)
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import socketserver
# subprocess only runs nft with argument lists built here, never a shell.
import subprocess  # nosec B404
from typing import Callable

from ddosguard.mitigation import is_protected, nft_element_argv, nft_setup_argv, protected_networks

log = logging.getLogger("ddosguard.enforcer")

MAX_REQUEST = 1024
MAX_TTL_S = 86_400


def handle(raw: bytes, networks: list, run: Callable = subprocess.run, table: str = "ddosguard") -> dict:
    """Validate one request and apply it. Never raises for bad input."""
    if len(raw) > MAX_REQUEST:
        return {"ok": False, "error": "request too large"}
    try:
        req = json.loads(raw)
        op, ip = req["op"], ipaddress.ip_address(req["ip"])
    except (ValueError, KeyError, TypeError):
        return {"ok": False, "error": "malformed request"}
    if op not in ("add", "delete"):
        return {"ok": False, "error": "unknown op"}
    if is_protected(ip, networks):
        return {"ok": False, "error": "protected address"}
    ttl = req.get("ttl_s", 0)
    if op == "add" and not (isinstance(ttl, int) and 1 <= ttl <= MAX_TTL_S):
        return {"ok": False, "error": "ttl_s must be an integer in 1..86400"}
    try:
        run(nft_element_argv(op, ip, table, ttl if op == "add" else None), check=True, shell=False,
            capture_output=True, timeout=5)
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return {"ok": False, "error": f"nft {op} failed"}
    log.info("%s %s", op, ip.compressed)
    return {"ok": True}


def serve(socket_path: str, networks: list, table: str = "ddosguard") -> None:
    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            reply = handle(self.rfile.readline(MAX_REQUEST + 1), networks, table=table)
            self.wfile.write(json.dumps(reply).encode() + b"\n")

    if os.path.exists(socket_path):
        os.unlink(socket_path)  # stale socket from a previous run
    os.umask(0o117)  # socket becomes 0660: owner and group 0 (the API's group) only
    with socketserver.ThreadingUnixStreamServer(socket_path, Handler) as server:
        log.info("enforcer listening on %s", socket_path)
        server.serve_forever()


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    for argv in nft_setup_argv():
        subprocess.run(argv, check=True, shell=False)  # nosec B603
    cidrs = tuple(c.strip() for c in os.environ.get("DDOSGUARD_PROTECTED_CIDRS", "").split(",") if c.strip())
    serve(os.environ.get("DDOSGUARD_ENFORCER_SOCKET", "/run/ddosguard/enforcer.sock"), protected_networks(cidrs))


if __name__ == "__main__":
    main()
