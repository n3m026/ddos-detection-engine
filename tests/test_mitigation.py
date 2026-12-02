import subprocess

import pytest

from ddosguard.mitigation import Mitigator


class FakeClock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class Recorder:
    def __init__(self):
        self.calls = []

    def __call__(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        return subprocess.CompletedProcess(argv, 0)


def make(mode="dry-run", **kw):
    clock, runner = FakeClock(), Recorder()
    m = Mitigator(mode, ttl_s=60, runner=runner, clock=clock, include_host_addresses=False, **kw)
    return m, clock, runner


@pytest.mark.parametrize("ip", ["127.0.0.1", "127.8.9.10", "::1", "0.0.0.0", "169.254.1.1", "fe80::1", "224.0.0.5"])
def test_builtin_protected_addresses_are_never_blocked(ip):
    m, _, runner = make("nftables")
    assert m.block(ip, "test").action == "refused-protected"
    assert runner.calls == []


def test_configured_gateway_cidr_is_protected():
    m, _, runner = make("nftables", protected_cidrs=("10.0.0.1/32", "192.168.50.0/24"))
    assert m.block("10.0.0.1", "spoofed").action == "refused-protected"
    assert m.block("192.168.50.77", "spoofed").action == "refused-protected"
    assert m.block("10.0.0.2", "flood").action == "blocked"
    assert len(runner.calls) == 1


@pytest.mark.parametrize("bad", ["1.2.3.4; rm -rf /", "999.1.1.1", "", "1.2.3.4 ", "$(id)", "10.0.0.0/8", "localhost"])
def test_invalid_addresses_never_reach_nft(bad):
    m, _, runner = make("nftables")
    assert m.block(bad, "test").action == "refused-invalid"
    assert runner.calls == []


def test_nft_is_called_with_argument_list_and_no_shell():
    m, _, runner = make("nftables")
    assert m.block("203.0.113.7", "flood").action == "blocked"
    argv, kwargs = runner.calls[0]
    assert argv == ["nft", "add", "element", "inet", "ddosguard", "blocklist_v4", "{", "203.0.113.7", "timeout", "60s", "}"]
    assert kwargs["shell"] is False and kwargs["check"] is True


def test_ipv6_goes_to_v6_set_in_canonical_form():
    m, _, runner = make("nftables")
    m.block("2001:DB8:0:0::1", "flood")
    assert runner.calls[0][0][5:8] == ["blocklist_v6", "{", "2001:db8::1"]


def test_dry_run_never_executes_anything():
    m, _, runner = make("dry-run")
    d = m.block("203.0.113.7", "flood")
    assert d.action == "dry-run" and d.expires_at == 1060.0
    assert runner.calls == [] and "203.0.113.7" in m.active()


def test_ttl_expiry_removes_block_and_cleans_up_nft():
    m, clock, runner = make("nftables")
    m.block("203.0.113.7", "flood")
    assert m.block("203.0.113.7", "again").action == "already-blocked"
    clock.t += 59
    assert m.expire() == []
    clock.t += 1
    assert m.expire() == ["203.0.113.7"]
    assert m.active() == {}
    assert runner.calls[-1][0][:3] == ["nft", "delete", "element"]
    assert m.block("203.0.113.7", "returns").action == "blocked"  # can be re-blocked after expiry


def test_nft_failure_is_reported_not_raised():
    def failing(argv, **kw):
        raise subprocess.CalledProcessError(1, argv)

    m = Mitigator("nftables", ttl_s=60, runner=failing, include_host_addresses=False)
    assert m.block("203.0.113.7", "flood").action == "failed"
    assert m.active() == {}


def test_bad_configuration_is_rejected():
    with pytest.raises(ValueError):
        Mitigator("iptables")
    with pytest.raises(ValueError):
        Mitigator("webhook", webhook_url="file:///etc/passwd")
    with pytest.raises(ValueError):
        Mitigator("dry-run", ttl_s=0)
    with pytest.raises(ValueError):
        Mitigator("dry-run", max_blocks_per_minute=0)


def test_circuit_breaker_trips_on_a_block_wave_and_recovers_after_cooldown():
    m, clock, runner = make("nftables", max_blocks_per_minute=3, breaker_cooldown_s=120)
    actions = [m.block(f"203.0.113.{i}", "wave").action for i in range(1, 6)]
    assert actions == ["blocked", "blocked", "blocked", "breaker-open", "breaker-open"]
    assert m.breaker_open() and len(runner.calls) == 3  # nothing reached nft after the trip
    clock.t += 119
    assert m.block("203.0.113.9", "still open").action == "breaker-open"
    clock.t += 2
    assert not m.breaker_open() and m.block("203.0.113.9", "recovered").action == "blocked"


def test_breaker_counts_only_the_last_minute():
    m, clock, _ = make("dry-run", max_blocks_per_minute=2)
    m.block("203.0.113.1", "a")
    clock.t += 61
    assert [m.block(f"203.0.113.{i}", "b").action for i in (2, 3)] == ["dry-run", "dry-run"]
