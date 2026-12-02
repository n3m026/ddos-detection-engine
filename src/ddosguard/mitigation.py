"""Source blocking with TTL auto-expiry, in dry-run, nftables or webhook mode.

Safety rules, applied before any mode acts:
1. The address must parse with ipaddress.ip_address(); nothing else reaches nft or a webhook.
2. Protected addresses are never blocked: loopback, unspecified, multicast, link-local,
   the built-in PROTECTED_DEFAULT networks, this host's own addresses, and every
   configured CIDR (gateway, sensor, upstream resolvers). A false positive or a spoofed
   source can therefore not make the engine cut off itself or its gateway.
3. Every block expires after ttl_s. nftables also gets a kernel-side element timeout,
   so blocks expire even if this process dies.
4. Blast-radius circuit breaker: when more than max_blocks_per_minute distinct addresses
   would be blocked within 60 s, automated blocking opens (alert-only) for breaker_cooldown_s.
   A spoofed-source flood or a false-positive wave cannot fill the blocklist or blackhole users.

nftables mode has two transports:
- direct: this process runs `nft` with an argument list (shell=False); needs CAP_NET_ADMIN.
- enforcer_socket set: this process holds NO capabilities and sends {"op","ip","ttl_s"} over a
  Unix socket to ddosguard.enforcer, the only process that runs nft (see docker-compose.nftables.yml).
Both use the ruleset from nft_setup_argv(): table inet ddosguard, timeout-capable sets
blocklist_v4/blocklist_v6, and an input-hook chain that drops their source addresses.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import shutil
import socket
# subprocess only runs nft with a validated argument list, never a shell.
import subprocess  # nosec B404
import threading
import time
import urllib.request
from collections import deque
from dataclasses import dataclass
from typing import Callable

log = logging.getLogger(__name__)

MODES = ("dry-run", "nftables", "webhook")
PROTECTED_DEFAULT = ("127.0.0.0/8", "::1/128", "0.0.0.0/8", "169.254.0.0/16", "fe80::/10", "224.0.0.0/4", "ff00::/8")

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def nft_setup_argv(table: str = "ddosguard") -> list[list[str]]:
    """Idempotent ruleset commands: re-running flushes the chain instead of duplicating rules."""
    base = ["nft", "add"]
    return [
        [*base, "table", "inet", table],
        [*base, "set", "inet", table, "blocklist_v4", "{", "type", "ipv4_addr", ";", "flags", "timeout", ";", "}"],
        [*base, "set", "inet", table, "blocklist_v6", "{", "type", "ipv6_addr", ";", "flags", "timeout", ";", "}"],
        [*base, "chain", "inet", table, "input", "{", "type", "filter", "hook", "input", "priority", "filter", ";", "}"],
        ["nft", "flush", "chain", "inet", table, "input"],
        [*base, "rule", "inet", table, "input", "ip", "saddr", "@blocklist_v4", "drop"],
        [*base, "rule", "inet", table, "input", "ip6", "saddr", "@blocklist_v6", "drop"],
    ]


def nft_element_argv(verb: str, ip: IPAddress, table: str = "ddosguard", ttl_s: int | None = None) -> list[str]:
    """`nft add|delete element` for one validated address; the kernel expires `add` after ttl_s."""
    set_name = "blocklist_v4" if ip.version == 4 else "blocklist_v6"
    element = [ip.compressed, "timeout", f"{int(ttl_s)}s"] if verb == "add" else [ip.compressed]
    return ["nft", verb, "element", "inet", table, set_name, "{", *element, "}"]


def protected_networks(cidrs: tuple[str, ...] = (), include_host_addresses: bool = True) -> list:
    nets = [*PROTECTED_DEFAULT, *cidrs]
    if include_host_addresses:
        nets += list(host_addresses())
    return [ipaddress.ip_network(n, strict=False) for n in nets]


def is_protected(ip: IPAddress, networks: list) -> bool:
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
        return True
    return any(ip.version == n.version and ip in n for n in networks)


def send_to_enforcer(socket_path: str, op: str, ip: IPAddress, ttl_s: int = 0) -> None:
    """One request/response round trip to ddosguard.enforcer; raises OSError unless it answers ok."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(5)
        sock.connect(socket_path)
        sock.sendall(json.dumps({"op": op, "ip": ip.compressed, "ttl_s": ttl_s}).encode() + b"\n")
        reply = json.loads(sock.makefile("rb").readline(4096) or b"{}")
    if not reply.get("ok"):
        raise OSError(f"enforcer refused {op} {ip.compressed}: {reply.get('error', 'no reply')}")


@dataclass(frozen=True)
class Decision:
    ip: str
    action: str  # blocked | dry-run | refused-invalid | refused-protected | already-blocked | breaker-open | failed
    reason: str
    expires_at: float | None = None


def host_addresses() -> set[str]:
    """Best-effort list of this host's own IPs, so the engine never blocks itself."""
    try:
        return {info[4][0] for info in socket.getaddrinfo(socket.gethostname(), None)}
    except OSError:
        return set()


class Mitigator:
    def __init__(
        self,
        mode: str = "dry-run",
        ttl_s: float = 300.0,
        protected_cidrs: tuple[str, ...] = (),
        webhook_url: str | None = None,
        nft_table: str = "ddosguard",
        runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
        clock: Callable[[], float] = time.monotonic,
        include_host_addresses: bool = True,
        enforcer_socket: str | None = None,
        max_blocks_per_minute: int = 20,
        breaker_cooldown_s: float = 300.0,
    ):
        if mode not in MODES:
            raise ValueError(f"mode must be one of {MODES}")
        if ttl_s <= 0:
            raise ValueError("ttl_s must be > 0")
        if max_blocks_per_minute < 1 or breaker_cooldown_s <= 0:
            raise ValueError("max_blocks_per_minute must be >= 1 and breaker_cooldown_s > 0")
        if mode == "webhook" and (not webhook_url or not webhook_url.startswith(("https://", "http://"))):
            raise ValueError("webhook mode needs an http(s) webhook_url")
        if mode == "nftables" and not enforcer_socket and shutil.which("nft") is None and runner is subprocess.run:
            raise ValueError("nftables mode needs the nft binary on PATH")
        self.mode, self.ttl_s, self.webhook_url, self.nft_table = mode, ttl_s, webhook_url, nft_table
        self._run, self._clock, self.enforcer_socket = runner, clock, enforcer_socket
        self.protected = protected_networks(protected_cidrs, include_host_addresses)
        self._active: dict[str, float] = {}
        self._lock = threading.Lock()
        self.max_blocks_per_minute, self.breaker_cooldown_s = max_blocks_per_minute, breaker_cooldown_s
        self._recent_blocks: deque[float] = deque()
        self._breaker_open_until = 0.0

    def breaker_open(self) -> bool:
        return self._clock() < self._breaker_open_until

    def is_protected(self, ip: IPAddress) -> bool:
        return is_protected(ip, self.protected)

    def block(self, raw_ip: str, reason: str) -> Decision:
        try:
            ip = ipaddress.ip_address(raw_ip)
        except ValueError:
            return Decision(str(raw_ip)[:64], "refused-invalid", reason)
        addr = ip.compressed
        if self.is_protected(ip):
            return Decision(addr, "refused-protected", reason)
        with self._lock:
            now = self._clock()
            if addr in self._active and self._active[addr] > now:
                return Decision(addr, "already-blocked", reason, self._active[addr])
            while self._recent_blocks and self._recent_blocks[0] <= now - 60:
                self._recent_blocks.popleft()
            if now < self._breaker_open_until or len(self._recent_blocks) >= self.max_blocks_per_minute:
                if now >= self._breaker_open_until:
                    self._breaker_open_until = now + self.breaker_cooldown_s
                    log.warning("circuit breaker open: %d blocks in 60 s; alert-only for %ss",
                                len(self._recent_blocks), self.breaker_cooldown_s)
                return Decision(addr, "breaker-open", reason)
            expires = now + self.ttl_s
            try:
                self._apply(ip)
            except (OSError, subprocess.CalledProcessError, ValueError) as e:
                log.error("mitigation %s failed for %s: %s", self.mode, addr, e)
                return Decision(addr, "failed", reason)
            self._active[addr] = expires
            self._recent_blocks.append(now)
        return Decision(addr, "dry-run" if self.mode == "dry-run" else "blocked", reason, expires)

    def expire(self) -> list[str]:
        """Remove blocks whose TTL passed and return their addresses."""
        with self._lock:
            now = self._clock()
            gone = [a for a, exp in self._active.items() if exp <= now]
            for addr in gone:
                del self._active[addr]
                if self.mode == "nftables":
                    try:  # the kernel timeout usually removed it already; a failure here is harmless
                        if self.enforcer_socket:
                            send_to_enforcer(self.enforcer_socket, "delete", ipaddress.ip_address(addr))
                        else:
                            self._run(self._nft_argv("delete", ipaddress.ip_address(addr)), check=True, shell=False,
                                      capture_output=True, timeout=5)
                    except (OSError, ValueError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
                        pass
        return gone

    def active(self) -> dict[str, float]:
        with self._lock:
            now = self._clock()
            return {a: round(exp - now, 1) for a, exp in self._active.items() if exp > now}

    def _nft_argv(self, verb: str, ip: IPAddress) -> list[str]:
        return nft_element_argv(verb, ip, self.nft_table, self.ttl_s)

    def _apply(self, ip: IPAddress) -> None:
        if self.mode == "dry-run":
            log.info("dry-run: would block %s for %ss", ip.compressed, self.ttl_s)
        elif self.mode == "nftables" and self.enforcer_socket:
            send_to_enforcer(self.enforcer_socket, "add", ip, int(self.ttl_s))
        elif self.mode == "nftables":
            self._run(self._nft_argv("add", ip), check=True, shell=False, capture_output=True, timeout=5)
        else:
            body = json.dumps({"action": "block", "ip": ip.compressed, "ttl_s": self.ttl_s}).encode()
            req = urllib.request.Request(self.webhook_url, data=body, headers={"Content-Type": "application/json"})
            # Scheme is restricted to http(s) in __init__.
            with urllib.request.urlopen(req, timeout=3) as resp:  # nosec B310
                if resp.status >= 300:
                    raise OSError(f"webhook returned HTTP {resp.status}")
