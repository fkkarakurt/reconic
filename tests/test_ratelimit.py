import time

import pytest

from reconic.core.ratelimit import RateLimiter


@pytest.mark.asyncio
async def test_rate_limiter_throttles_to_configured_rate():
    # 20 req/s: 5 acquisitions after the initial burst should take ~>=0.15s.
    limiter = RateLimiter(rate=20, jitter=0.0, burst=1.0)
    start = time.monotonic()
    for _ in range(5):
        await limiter.acquire()
    assert time.monotonic() - start >= 0.15


@pytest.mark.asyncio
async def test_unlimited_rate_is_fast():
    limiter = RateLimiter(rate=0, jitter=0.0)
    start = time.monotonic()
    for _ in range(100):
        await limiter.acquire()
    assert time.monotonic() - start < 0.1


def test_throttle_reduces_rate():
    limiter = RateLimiter(rate=10)
    limiter.throttle(0.5)
    assert limiter.rate == 5
