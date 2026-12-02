"""The privileged helper must re-validate everything: a compromised API gets nothing beyond timed blocks."""

import json
import subprocess

import pytest

from ddosguard.enforcer import MAX_REQUEST, handle
from ddosguard.mitigation import protected_networks

NETS = protected_networks(("10.20.30.1/32",), include_host_addresses=False)


class Recorder:
    def __init__(self):
        self.calls = []

    def __call__(self, argv, **kw):
        self.calls.append((argv, kw))
        return subprocess.CompletedProcess(argv, 0)


def req(**kw) -> bytes:
    return json.dumps(kw).encode()


def test_add_and_delete_run_exact_argv_without_shell():
    run = Recorder()
    assert handle(req(op="add", ip="203.0.113.7", ttl_s=120), NETS, run) == {"ok": True}
    assert handle(req(op="delete", ip="2001:DB8::66"), NETS, run) == {"ok": True}
    assert run.calls[0][0] == ["nft", "add", "element", "inet", "ddosguard", "blocklist_v4", "{", "203.0.113.7", "timeout", "120s", "}"]
    assert run.calls[1][0] == ["nft", "delete", "element", "inet", "ddosguard", "blocklist_v6", "{", "2001:db8::66", "}"]
    assert all(kw["shell"] is False for _, kw in run.calls)


@pytest.mark.parametrize("raw", [
    b"not json", b"[]", req(op="flush", ip="203.0.113.7"), req(op="add", ip="1.2.3.4; nft flush ruleset", ttl_s=60),
    req(op="add", ip="203.0.113.7"), req(op="add", ip="203.0.113.7", ttl_s=0), req(op="add", ip="203.0.113.7", ttl_s=10**9),
    req(op="add", ip="203.0.113.7", ttl_s="60"), req(op="add", ip="127.0.0.1", ttl_s=60), req(op="add", ip="10.20.30.1", ttl_s=60),
    b"x" * (MAX_REQUEST + 1),
])
def test_everything_else_is_refused_before_nft_runs(raw):
    run = Recorder()
    reply = handle(raw, NETS, run)
    assert reply["ok"] is False and reply["error"]
    assert run.calls == []


def test_nft_failure_is_reported_not_raised():
    def failing(argv, **kw):
        raise subprocess.CalledProcessError(1, argv)

    assert handle(req(op="add", ip="203.0.113.7", ttl_s=60), NETS, failing) == {"ok": False, "error": "nft add failed"}
