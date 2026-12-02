"""End-to-end live lab check (needs Docker): flood the lab, assert detection, metrics and audit.

1. Start api, sensor, prometheus and grafana (with --nftables: real kernel blocking).
2. udp-flood from the attacker container. Expect an alert with the "ml" layer for :9999.
3. syn-flood. Expect an alert with the "syn_rate" layer for :8000 (TCP flag counts from the sensor).
4. Check /metrics counters moved, Prometheus scraped them, Grafana provisioned the dashboard,
   and verify_audit_log.py inside the api container prints OK.
5. Always: the api process runs as uid 10001 with an empty effective capability set.
   With --nftables: the enforcer holds only CAP_NET_ADMIN, and the attacker's address must be
   in the kernel set with a timeout (read through the enforcer, the only container allowed to)

Writes the observed values to --out (JSON). Exit code 0 only if every check passed.
Usage: python scripts/lab_e2e.py [--nftables] [--out lab_results.json] [--keep]
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
# subprocess only runs `docker compose` with fixed argument lists.
import subprocess  # nosec B404
import sys
import time
import urllib.request
from pathlib import Path

API = "http://127.0.0.1:8000"
COMPOSE_ENV: dict[str, str] = {}  # extra variables for docker compose (the generated signing key)
ATTACKER = "172.28.0.66"


def env_value(name: str) -> str:
    if os.environ.get(name):
        return os.environ[name]
    for line in Path(".env").read_text().splitlines():
        if line.startswith(f"{name}="):
            return line.split("=", 1)[1].strip()
    raise SystemExit(f"{name} not set (environment or .env)")


def compose(files: list[str], *args: str, check: bool = True) -> subprocess.CompletedProcess:
    argv = ["docker", "compose", *[a for f in files for a in ("-f", f)], *args]
    print("+", " ".join(argv), flush=True)
    r = subprocess.run(argv, capture_output=True, text=True, env=os.environ | COMPOSE_ENV)  # nosec B603
    if check and r.returncode != 0:
        raise AssertionError(f"{' '.join(argv[2:])} failed (exit {r.returncode}): {r.stderr.strip()[-2000:]}")
    return r


def http(path: str, key: str | None = None, base: str = API, auth: str | None = None):
    headers = {"X-API-Key": key} if key else {}
    if auth:
        headers["Authorization"] = "Basic " + base64.b64encode(auth.encode()).decode()
    # Fixed loopback URLs of the local lab.
    with urllib.request.urlopen(urllib.request.Request(base + path, headers=headers), timeout=10) as r:  # nosec B310
        body = r.read().decode()
    return json.loads(body) if body.startswith(("{", "[")) else body


def wait_for(what: str, fn, timeout: float = 120.0, every: float = 2.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if (value := fn()):
                return value
        except OSError:
            pass
        time.sleep(every)
    raise AssertionError(f"timed out waiting for {what}")


def cap_eff(files: list[str], service: str) -> str:
    """Effective capability mask of the service's PID 1, from /proc/1/status."""
    status = compose(files, "exec", "-T", service, "cat", "/proc/1/status").stdout
    return re.search(r"^CapEff:\s*([0-9a-f]+)$", status, re.M).group(1)


def check(condition: bool, message: str) -> None:
    """Like assert, but survives python -O."""
    if not condition:
        raise AssertionError(message)


def metric(text: str, name: str) -> float:
    m = re.search(rf"^{re.escape(name)} ([0-9.e+-]+)$", text, re.M)
    return float(m.group(1)) if m else 0.0


def find_alert(key: str, dst_port: str, layer: str):
    for e in http("/v1/audit?limit=500", key)["entries"]:
        p = e["payload"]
        if e["event"] == "detection" and p.get("src_ip") == ATTACKER and layer in p["layers"] \
                and any(d.endswith(f":{dst_port}") for d in p["dst"]):
            return p
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--nftables", action="store_true")
    ap.add_argument("--out", type=Path, default=Path("lab_results.json"))
    ap.add_argument("--keep", action="store_true", help="leave the stack running")
    args = ap.parse_args()
    files = ["docker-compose.yml"] + (["docker-compose.nftables.yml"] if args.nftables else [])
    key, grafana_pw = env_value("DDOSGUARD_API_KEY"), env_value("GRAFANA_ADMIN_PASSWORD")
    results: dict = {"mode": "nftables" if args.nftables else "dry-run"}
    try:
        services = ["api", "sensor", "prometheus", "grafana"] + (["enforcer"] if args.nftables else [])
        compose(files, "build", "api")
        keygen = compose(files, "run", "--rm", "--no-deps", "--entrypoint", "python", "api",
                         "/app/scripts/verify_audit_log.py", "--keygen").stdout
        COMPOSE_ENV["AUDIT_SIGNING_PRIVATE_KEY"] = re.search(r"AUDIT_SIGNING_PRIVATE_KEY=([0-9a-f]{64})", keygen).group(1)
        pubkey = re.search(r"--verify-pubkey\): ([0-9a-f]{64})", keygen).group(1)
        compose(files, "up", "-d", "--build", "--wait", *services)
        wait_for("api health", lambda: http("/health") == {"status": "ok"})
        time.sleep(3)  # let tcpdump start listening
        before = http("/metrics")

        compose(files, "--profile", "attack", "run", "--rm", "attacker", "udp-flood")
        udp = wait_for("UDP flood alert with ml layer", lambda: find_alert(key, "9999", "ml"))
        compose(files, "--profile", "attack", "run", "--rm", "attacker", "syn-flood")
        syn = wait_for("SYN flood alert with syn_rate layer", lambda: find_alert(key, "8000", "syn_rate"))
        results["udp_flood_alert"] = {k: udp[k] for k in ("layers", "flows", "packets", "max_probability", "families", "reasons")}
        results["syn_flood_alert"] = {k: syn[k] for k in ("layers", "flows", "packets", "max_probability")}

        after = http("/metrics")
        names = ["ddosguard_flows_inspected_total", 'ddosguard_detections_total{layer="ml"}',
                 'ddosguard_detections_total{layer="src_rate"}', 'ddosguard_detections_total{layer="dst_rate"}',
                 "ddosguard_mitigations_active", "ddosguard_audit_head_seq", "ddosguard_inference_seconds_count",
                 'ddosguard_detections_total{layer="syn_rate"}', "ddosguard_shadow_alerts_total",
                 "ddosguard_circuit_breaker_open"]
        results["metrics_before"] = {n: metric(before, n) for n in names}
        results["metrics_after"] = {n: metric(after, n) for n in names}
        for n in names[:3]:
            check(results["metrics_after"][n] > results["metrics_before"][n], f"{n} did not increase")
        results["mitigations"] = [e["payload"] for e in http("/v1/audit?limit=500", key)["entries"] if e["event"] == "mitigation"]
        check(any(m["ip"] == ATTACKER for m in results["mitigations"]), "attacker was never mitigated")

        target = results["metrics_after"]["ddosguard_flows_inspected_total"]

        def prom_caught_up():
            r = http("/api/v1/query?query=ddosguard_flows_inspected_total", base="http://127.0.0.1:9090")["data"]["result"]
            return r and float(r[0]["value"][1]) >= target and float(r[0]["value"][1])

        results["prometheus_flows_inspected"] = wait_for("Prometheus to scrape the post-attack counter", prom_caught_up, timeout=60)
        search = wait_for("Grafana dashboard", lambda: http("/api/search?query=ddosguard", base="http://127.0.0.1:3000",
                                                            auth=f"admin:{grafana_pw}"), timeout=90)
        results["grafana_dashboards"] = [d["uid"] for d in search]
        check("ddosguard" in results["grafana_dashboards"], "dashboard not provisioned")

        v = compose(files, "exec", "-T", "api", "python", "/app/scripts/verify_audit_log.py", "/data/audit.db",
                    "--verify-pubkey", pubkey, check=False)
        results["verify_audit_log"] = v.stdout.strip() or v.stderr.strip()
        check(v.returncode == 0 and v.stdout.startswith("OK"), results["verify_audit_log"])

        results["api_uid"] = compose(files, "exec", "-T", "api", "id", "-u").stdout.strip()
        results["api_pid1_capeff"] = cap_eff(files, "api")
        check(results["api_uid"] == "10001", f"api runs as uid {results['api_uid']}, expected 10001")
        check(int(results["api_pid1_capeff"], 16) == 0, f"api holds capabilities: CapEff {results['api_pid1_capeff']}")

        if args.nftables:
            results["enforcer_pid1_capeff"] = cap_eff(files, "enforcer")
            check(int(results["enforcer_pid1_capeff"], 16) == 1 << 12, "enforcer must hold exactly CAP_NET_ADMIN (bit 12)")
            s = compose(files, "exec", "-T", "enforcer", "nft", "-j", "list", "set", "inet", "ddosguard", "blocklist_v4")
            elems = [e["elem"] if isinstance(e, dict) else {"val": e}
                     for item in json.loads(s.stdout)["nftables"] for e in item.get("set", {}).get("elem", [])]
            results["nft_blocklist_v4"] = elems
            check(any(e["val"] == ATTACKER and e.get("expires") for e in elems), "attacker not in kernel set with a timeout")

        results["passed"] = True
        return 0
    except AssertionError as e:
        results["passed"], results["failure"] = False, str(e)
        print("FAILED:", e, file=sys.stderr)
        for svc in ("api", "sensor", "prometheus", "grafana"):
            print(compose(files, "logs", "--tail", "60", svc, check=False).stdout, file=sys.stderr)
        return 1
    finally:
        args.out.write_text(json.dumps(results, indent=2))
        print(json.dumps(results, indent=2))
        if not args.keep:
            compose(files, "--profile", "attack", "down", "-v", check=False)


if __name__ == "__main__":
    sys.exit(main())
