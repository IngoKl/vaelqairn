"""Request pacing shared by all conversations in a run."""

from __future__ import annotations

import asyncio
import weakref
from collections import deque
from time import monotonic

from vaelqairn.schemas import RateUnit

__all__ = ["UNIT_SECONDS", "PacingPool", "RateLimiter", "RateUnit", "WindowLimiter", "interval_for"]

#: Seconds per rate unit.
UNIT_SECONDS: dict[str, float] = {"second": 1.0, "minute": 60.0, "hour": 3600.0}


def interval_for(rate: float | None, unit: RateUnit = "second") -> float:
    """Seconds between request starts for ``rate`` requests per ``unit`` (``0``: unpaced)."""
    if not rate or rate <= 0:
        return 0.0
    return UNIT_SECONDS[unit] / rate


class RateLimiter:
    """Evenly spaces request starts (e.g. 30/minute → one every 2 s) and honours global pauses.

    Every retry wait of a paced conversation (the system's ``Retry-After``, or the exponential
    back-off when it sends none) calls :meth:`pause_for`, which holds back *all* paced requests of
    the run, not just the one being retried.
    """

    def __init__(self, rate: float | None = None, unit: RateUnit = "second") -> None:
        self.interval = interval_for(rate, unit)
        self._next = 0.0
        self._paused_until = 0.0
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        """Wait until the next request may start."""
        async with self._lock:
            # Re-check after every sleep: a Retry-After pause may arrive while this caller waits.
            while True:
                now = monotonic()
                target = max(self._next, self._paused_until)
                if target <= now:
                    break
                await asyncio.sleep(target - now)
            if self.interval:
                self._next = monotonic() + self.interval

    def pause_for(self, seconds: float) -> None:
        """Hold back every paced request for ``seconds`` (e.g. the system's ``Retry-After``)."""
        self._paused_until = max(self._paused_until, monotonic() + max(0.0, seconds))


class PacingPool:
    """The rate limiters and concurrency caps of the systems under test, shared by every session that
    talks to one surface of a target at the same setting: runs side by side, their helper sessions (a
    judge, an attacker) and chats. Two runs at a target's 30 requests per minute then send 30 per
    minute together, not 60, and a ``Retry-After`` pause holds back all of them. A session with another
    setting (a run's own override) gets a pacer of its own. A pacer lives as long as a session uses it."""

    def __init__(self) -> None:
        self._limiters: weakref.WeakValueDictionary[tuple[str, float], RateLimiter] = (
            weakref.WeakValueDictionary()
        )
        self._semaphores: weakref.WeakValueDictionary[tuple[str, int], asyncio.Semaphore] = (
            weakref.WeakValueDictionary()
        )

    def limiter(self, surface: str, rate: float | None, unit: RateUnit = "second") -> RateLimiter:
        """The rate limiter for ``surface`` (``"<target id>/<surface id>"``) at this rate."""
        key = (surface, interval_for(rate, unit))
        limiter = self._limiters.get(key)
        if limiter is None:
            limiter = self._limiters[key] = RateLimiter(rate, unit)
        return limiter

    def semaphore(self, surface: str, concurrency: int | None) -> asyncio.Semaphore | None:
        """The concurrency cap for ``surface`` at this many requests in flight (``None``: no cap)."""
        if not concurrency or concurrency <= 0:
            return None
        key = (surface, concurrency)
        semaphore = self._semaphores.get(key)
        if semaphore is None:
            semaphore = self._semaphores[key] = asyncio.Semaphore(concurrency)
        return semaphore


class WindowLimiter:
    """At most ``limit`` acquisitions per sliding ``window_s`` seconds (bursts are allowed).

    Mirrors server-side limits like "5 logins per minute" more closely than even spacing.
    """

    def __init__(self, limit: int, window_s: float) -> None:
        self.limit = max(1, limit)
        self.window = window_s
        self._times: deque[float] = deque()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        async with self._lock:
            while True:
                now = monotonic()
                while self._times and now - self._times[0] >= self.window:
                    self._times.popleft()
                if len(self._times) < self.limit:
                    self._times.append(now)
                    return
                await asyncio.sleep(self.window - (now - self._times[0]))
