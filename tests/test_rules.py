import pytest

from ddosguard.rules import SlidingWindowRateRule


def feed(rule, key, pps, seconds, start=0.0):
    """Feed `pps` packets per second, one observation per second; return the last verdict."""
    fired = False
    for i in range(seconds):
        fired = rule.observe(key, start + i, pps)
    return fired


def test_flood_above_limit_fires():
    assert feed(SlidingWindowRateRule(max_pps=500, window_s=10), "10.0.0.5", pps=1000, seconds=10)


def test_traffic_below_limit_does_not_fire():
    assert not feed(SlidingWindowRateRule(max_pps=500, window_s=10), "10.0.0.5", pps=400, seconds=60)


def test_low_and_slow_evades_but_is_capped_at_max_pps():
    rule = SlidingWindowRateRule(max_pps=500, window_s=10)
    assert not feed(rule, "v", pps=500, seconds=30)  # exactly at the cap: allowed
    assert rule.observe("v", 30, 501 + 500)  # one second over the cap: fires


def test_window_expires_old_packets():
    rule = SlidingWindowRateRule(max_pps=100, window_s=10)
    assert rule.observe("v", 0, 5000)
    assert not rule.observe("v", 10, 1)  # burst left the window


def test_keys_are_independent():
    rule = SlidingWindowRateRule(max_pps=100, window_s=10)
    assert rule.observe("a", 0, 5000)
    assert not rule.observe("b", 0, 10)


def test_rejects_time_going_backwards_and_negative_counts():
    rule = SlidingWindowRateRule(max_pps=100)
    rule.observe("v", 5, 1)
    with pytest.raises(ValueError):
        rule.observe("v", 4, 1)
    with pytest.raises(ValueError):
        rule.observe("v", 6, -1)
