"""Deterministic rate-limit rule: the fallback that does not depend on the ML model.

Counts packets per key (for example a destination IP) over a sliding time window, and
fires when the window total exceeds max_pps * window_s.

- It never looks at packet sizes or flow shape, so payload padding cannot evade it.
- Low-and-slow traffic below max_pps does evade it, but then that key's attack rate
  is capped at max_pps by construction.

It needs timestamps and addresses, which the CIC-DDoS2019 parquet release does not
contain. Its live behaviour is shown in the M5 replay lab, not in reports/evasion.md.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import dataclass, field


@dataclass
class SlidingWindowRateRule:
    max_pps: float
    window_s: float = 10.0
    _events: dict = field(default_factory=lambda: defaultdict(deque), repr=False)
    _totals: dict = field(default_factory=lambda: defaultdict(int), repr=False)

    def observe(self, key: str, ts: float, packets: int) -> bool:
        """Record `packets` for `key` at time `ts` (seconds). Return True if the key is over the limit."""
        if packets < 0:
            raise ValueError("packets must be >= 0")
        q = self._events[key]
        if q and ts < q[-1][0]:
            raise ValueError("timestamps must be non-decreasing per key")
        q.append((ts, packets))
        self._totals[key] += packets
        while q[0][0] <= ts - self.window_s:
            self._totals[key] -= q.popleft()[1]
        return self._totals[key] > self.max_pps * self.window_s

    def evict_idle(self, now: float) -> int:
        """Forget keys with no packets inside the window ending at `now`. Returns how many were dropped."""
        idle = [k for k, q in self._events.items() if q[-1][0] <= now - self.window_s]
        for k in idle:
            del self._events[k], self._totals[k]
        return len(idle)
