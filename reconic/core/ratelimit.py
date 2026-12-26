"""Asynchronous token-bucket rate limiter with optional jitter.

The bucket refills continuously at ``rate`` tokens per second up to a small
burst ceiling. Every outbound request awaits one token, which smooths traffic
into a steady stream instead of bursts that trip rate-based WAF rules. Jitter
adds a small random delay so the request cadence is not perfectly periodic.
"""

from __future__ import annotations

import asyncio
import random
import time


class RateLimiter:
    def __init__(self, rate: float, jitter: float = 0.0, burst: float = 1.0):
        # rate <= 0 means "no limit": acquire() becomes a cheap no-op (plus jitter).
        self.rate = max(0.0, float(rate))
        self.jitter = max(0.0, float(jitter))
        self.capacity = max(1.0, float(burst))
        self._tokens = self.capacity
        self._updated = time.monotonic()
        self._lock = asyncio.Lock()

    def _refill(self) -> None:
        now = time.monotonic()
        elapsed = now - self._updated
        self._updated = now
        self._tokens = min(self.capacity, self._tokens + elapsed * self.rate)

    async def acquire(self) -> None:
        if self.rate > 0:
            async with self._lock:
                self._refill()
                while self._tokens < 1.0:
                    deficit = 1.0 - self._tokens
                    await asyncio.sleep(deficit / self.rate)
                    self._refill()
                self._tokens -= 1.0
        if self.jitter > 0:
            await asyncio.sleep(random.uniform(0.0, self.jitter))

    def throttle(self, factor: float = 0.5) -> None:
        """Permanently reduce throughput (used by WAF adaptation)."""
        if self.rate <= 0:
            # Was unlimited: impose a conservative ceiling to start backing off.
            self.rate = 10.0
        self.rate = max(0.5, self.rate * factor)
