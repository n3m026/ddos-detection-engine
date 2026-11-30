"""Lab sensor: capture the lab subnet in fixed time windows and POST each window to the API.

tcpdump rotates a file every SENSOR_WINDOW_S seconds (only when a packet arrives). A window is
uploaded once a newer file exists, or once it has been idle for longer than one window, so the
last window of an attack is not held back. Flows that cross a window boundary are split in two:
a known limit of windowed capture.

Standard library only. Configuration comes from the environment; the API key is never logged.
"""

from __future__ import annotations

import glob
import json
import os
# subprocess only starts tcpdump with a fixed argument list.
import subprocess  # nosec B404
import sys
import tempfile
import time
import urllib.error
import urllib.request

API = os.environ.get("DDOSGUARD_API_URL", "http://127.0.0.1:8000")
KEY = os.environ["DDOSGUARD_API_KEY"]
WINDOW = int(os.environ.get("SENSOR_WINDOW_S", "5"))
BPF = os.environ.get("SENSOR_BPF", "net 172.28.0.0/24")


def log(**fields) -> None:
    print(json.dumps({"ts": round(time.time(), 3), **fields}), flush=True)


def upload(path: str) -> bool:
    """POST one window. True when the file is done with (sent, or rejected as invalid)."""
    with open(path, "rb") as f:
        body = f.read()
    if len(body) <= 24:  # pcap header only: no packets
        return True
    req = urllib.request.Request(f"{API}/v1/pcap", data=body, method="POST",
                                 headers={"X-API-Key": KEY, "Content-Type": "application/vnd.tcpdump.pcap"})
    try:
        # API URL is fixed configuration (loopback in the lab), not user input.
        with urllib.request.urlopen(req, timeout=30) as resp:  # nosec B310
            r = json.load(resp)
        log(event="window", file=os.path.basename(path), bytes=len(body), flows=r["flows"], flagged=r["flagged"],
            mitigations=[(m["ip"], m["action"]) for m in r["mitigations"]])
        return True
    except urllib.error.HTTPError as e:
        log(event="upload_rejected", file=os.path.basename(path), status=e.code)
        return 400 <= e.code < 500 and e.code != 429
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        log(event="upload_failed", file=os.path.basename(path), error=type(e).__name__)
        return False


def main() -> int:
    cap_dir = tempfile.mkdtemp(prefix="capture-")  # private dir on the container's /tmp tmpfs
    argv = ["tcpdump", "-i", "any", "-y", "LINUX_SLL", "-n", "-U", "-s", "160",
            "-G", str(WINDOW), "-w", f"{cap_dir}/win-%s.pcap", *BPF.split()]
    proc = subprocess.Popen(argv, stderr=subprocess.PIPE, text=True)  # nosec B603
    log(event="sensor_start", window_s=WINDOW, bpf=BPF, api=API)
    while proc.poll() is None:
        files = sorted(glob.glob(f"{cap_dir}/win-*.pcap"), key=os.path.getmtime)
        for i, path in enumerate(files):
            newest = i == len(files) - 1
            if newest and time.time() - os.path.getmtime(path) <= WINDOW + 1:
                continue  # tcpdump may still append to it
            if upload(path):
                os.remove(path)
        time.sleep(1)
    log(event="tcpdump_exit", code=proc.returncode, stderr=(proc.stderr.read() if proc.stderr else "")[-500:])
    return 1


if __name__ == "__main__":
    sys.exit(main())
