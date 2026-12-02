"""Real nftables integration test: no mocks, real `nft`, real kernel set timeouts.

Needs Linux, the nft binary and CAP_NET_ADMIN. CI runs it with sudo on ubuntu-latest:
    sudo -E env "PATH=$PATH" DDOSGUARD_NFT_TEST=1 pytest tests/integration
It uses its own table (ddosguard_ci) and deletes it afterwards.
"""

import json
import os
import shutil
import subprocess
import time

import pytest

from ddosguard.mitigation import Mitigator, nft_setup_argv

TABLE = "ddosguard_ci"
pytestmark = pytest.mark.skipif(
    os.environ.get("DDOSGUARD_NFT_TEST") != "1" or shutil.which("nft") is None,
    reason="set DDOSGUARD_NFT_TEST=1 on Linux with nft and CAP_NET_ADMIN",
)


def nft(*args: str) -> str:
    return subprocess.run(["nft", *args], check=True, capture_output=True, text=True).stdout


def set_elements(name: str = "blocklist_v4") -> dict[str, int | None]:
    """address -> remaining timeout in seconds, read from `nft -j list set`."""
    data = json.loads(nft("-j", "list", "set", "inet", TABLE, name))
    out = {}
    for item in data["nftables"]:
        for el in item.get("set", {}).get("elem", []):
            if isinstance(el, dict) and "elem" in el:
                out[el["elem"]["val"]] = el["elem"].get("expires")
            else:
                out[el] = None
    return out


@pytest.fixture
def table():
    for argv in nft_setup_argv(TABLE):
        subprocess.run(argv, check=True)
    for argv in nft_setup_argv(TABLE):  # idempotent: a second run must not fail or duplicate rules
        subprocess.run(argv, check=True)
    yield
    subprocess.run(["nft", "delete", "table", "inet", TABLE], check=False)


def test_ruleset_has_one_drop_rule_per_family(table):
    chain = nft("list", "chain", "inet", TABLE, "input")
    assert chain.count("@blocklist_v4 drop") == 1 and chain.count("@blocklist_v6 drop") == 1


def test_block_inserts_element_with_kernel_timeout_then_kernel_expires_it(table):
    m = Mitigator("nftables", ttl_s=2, nft_table=TABLE)
    assert m.block("203.0.113.7", "ci").action == "blocked"
    elements = set_elements()
    assert "203.0.113.7" in elements and elements["203.0.113.7"] is not None and elements["203.0.113.7"] <= 2
    time.sleep(3.5)
    assert "203.0.113.7" not in set_elements()  # removed by the kernel, not by Python
    assert m.expire() == ["203.0.113.7"]  # bookkeeping cleanup; deleting an already-gone element is tolerated


def test_expire_deletes_element_before_kernel_timeout(table):
    m = Mitigator("nftables", ttl_s=600, nft_table=TABLE)
    m.block("2001:db8::66", "ci")
    assert "2001:db8::66" in set_elements("blocklist_v6")
    m._active = {ip: 0.0 for ip in m._active}  # pretend the TTL passed
    assert m.expire() == ["2001:db8::66"]
    assert "2001:db8::66" not in set_elements("blocklist_v6")


@pytest.mark.parametrize("ip", ["127.0.0.1", "::1", "10.20.30.1"])
def test_protected_addresses_are_refused_before_nft_runs(table, ip):
    m = Mitigator("nftables", ttl_s=60, nft_table=TABLE, protected_cidrs=("10.20.30.1/32",))
    assert m.block(ip, "spoofed").action == "refused-protected"
    assert set_elements() == {} and set_elements("blocklist_v6") == {}


def test_uncapable_api_blocks_through_the_enforcer_socket(table, tmp_path):
    """The API side (Mitigator with enforcer_socket) never runs nft; the enforcer does, and re-validates."""
    import threading

    from ddosguard.enforcer import serve
    from ddosguard.mitigation import protected_networks

    sock = str(tmp_path / "enforcer.sock")
    threading.Thread(target=serve, args=(sock, protected_networks(("10.20.30.1/32",)), TABLE), daemon=True).start()
    for _ in range(50):
        if os.path.exists(sock):
            break
        time.sleep(0.1)
    m = Mitigator("nftables", ttl_s=60, enforcer_socket=sock, runner=None)  # runner=None: any direct nft call would crash
    assert m.block("198.51.100.9", "ci").action == "blocked"
    assert "198.51.100.9" in set_elements()
    m._active = {ip: 0.0 for ip in m._active}
    assert m.expire() == ["198.51.100.9"] and "198.51.100.9" not in set_elements()
