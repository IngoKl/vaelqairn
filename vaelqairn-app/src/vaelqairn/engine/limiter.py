"""Request pacing shared by all conversations in a run."""

from __future__ import annotations

import asyncio
import weakref
from collections import deque
from collections.abc import AsyncIterator, Callable, Iterable, Iterator
from contextlib import AsyncExitStack, asynccontextmanager, contextmanager
from dataclasses import dataclass, field
from time import monotonic

from vaelqairn.schemas import RateUnit

__all__ = [
    "UNIT_SECONDS",
    "PacingPool",
    "RateLimiter",
    "RateUnit",
    "SurfaceActivity",
    "SurfaceUse",
    "Throttle",
    "Turns",
    "WindowLimiter",
    "interval_for",
]

#: Seconds per rate unit.
UNIT_SECONDS: dict[str, float] = {"second": 1.0, "minute": 60.0, "hour": 3600.0}


def interval_for(rate: float | None, unit: RateUnit = "second") -> float:
    """Seconds between request starts for ``rate`` requests per ``unit`` (``0``: unpaced)."""
    if not rate or rate <= 0:
        return 0.0
    return UNIT_SECONDS[unit] / rate


class RateLimiter:
    """Evenly spaces request starts (e.g. 30/minute → one every 2 s) and honors global pauses.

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


#: The spacing after a system's first HTTP 429, unless its rate limit already spaces requests wider.
FIRST_SLOWDOWN_S = 1.0
#: The widest spacing repeated 429s lead to (a slower rate limit of its own stays as it is).
MAX_SLOWDOWN_S = 60.0
#: A system that got no request for this long starts at its normal pace again.
SLOWDOWN_IDLE_S = 600.0


class Throttle:
    """What a system's HTTP 429 does to everything sent to it: from then on one request at a time, spaced
    out, and twice as far apart whenever it still refuses. It stays so while the system is in use; going back
    to the old pace by itself would only run into the limit again."""

    def __init__(self) -> None:
        #: Seconds between request starts (``0``: not slowed down).
        self.interval = 0.0
        #: Held by the one request in flight while slowed down.
        self.turn = asyncio.Lock()
        self._next = 0.0
        self._paused_until = 0.0
        self._slowed_at = 0.0
        self._used_at = 0.0

    @property
    def active(self) -> bool:
        return self.interval > 0

    def refresh(self) -> None:
        """Forget a slowdown nobody has used for :data:`SLOWDOWN_IDLE_S`; note the use otherwise."""
        now = monotonic()
        if self.active and not self.turn.locked() and now - self._used_at > SLOWDOWN_IDLE_S:
            self.interval = 0.0
        self._used_at = now

    def slow_down(self, sent_at: float, base: float = 0.0) -> bool:
        """The system refused a request sent at ``sent_at`` (``monotonic``) under a rate limit of one every
        ``base`` seconds. ``False``: it was sent before the last slowdown, which already answers it (the
        requests in flight together are refused together)."""
        if self.active and sent_at < self._slowed_at:
            return False
        wider = min(MAX_SLOWDOWN_S, 2 * max(self.interval, base))
        self.interval = max(FIRST_SLOWDOWN_S, base, self.interval, wider)
        now = self._slowed_at = self._used_at = monotonic()
        self._next = max(self._next, now + self.interval)
        return True

    def pause_for(self, seconds: float) -> None:
        """Send nothing for ``seconds`` (the system's ``Retry-After``)."""
        self._paused_until = max(self._paused_until, monotonic() + max(0.0, seconds))

    async def wait(self) -> None:
        """Wait until the next request may start (the caller holds :attr:`turn`)."""
        while True:  # again after every sleep: a longer Retry-After may arrive meanwhile
            now = monotonic()
            target = max(self._next, self._paused_until)
            if target <= now:
                break
            await asyncio.sleep(target - now)
        self._used_at = monotonic()
        self._next = self._used_at + self.interval


class PacingPool:
    """The rate limiters and concurrency caps of the systems under test, shared by every session that
    talks to one surface of a target at the same setting: runs side by side, their helper sessions (a
    judge, an attacker) and chats. Two runs at a target's 30 requests per minute then send 30 per
    minute together, not 60, and a ``Retry-After`` pause holds back all of them. A session with another
    setting (a run's own override) gets a pacer of its own, but the same :class:`Throttle`: a system that
    refuses requests refuses everybody's. A pacer lives as long as a session uses it."""

    def __init__(self) -> None:
        self._limiters: weakref.WeakValueDictionary[tuple[str, float], RateLimiter] = (
            weakref.WeakValueDictionary()
        )
        self._semaphores: weakref.WeakValueDictionary[tuple[str, int], asyncio.Semaphore] = (
            weakref.WeakValueDictionary()
        )
        self._throttles: weakref.WeakValueDictionary[str, Throttle] = weakref.WeakValueDictionary()

    def throttle(self, surface: str) -> Throttle:
        """What ``surface``'s HTTP 429s did to its pace, whatever setting a session uses."""
        throttle = self._throttles.get(surface)
        if throttle is None:
            throttle = self._throttles[surface] = Throttle()
        return throttle

    def limiter(self, surface: str, rate: float | None, unit: RateUnit = "second") -> RateLimiter:
        """The rate limiter for ``surface`` (its key: ``RunManager.pacing_for``) at this rate."""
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


@dataclass(eq=False)
class SurfaceUse:
    """One run's (or chat's) use of a surface, and who else used it meanwhile."""

    owner: str
    name: str
    module: str
    #: ``{owner: {"run_id", "name", "module"}}`` of every other use that overlapped this one.
    others: dict[str, dict[str, str]] = field(default_factory=dict)

    def label(self) -> dict[str, str]:
        return {"run_id": self.owner, "name": self.name, "module": self.module}


class SurfaceActivity:
    """Which runs use which surface right now. Two that overlap load the same system at the same time, so
    the latencies and throughput either measures include the other's traffic."""

    def __init__(self) -> None:
        self._open: dict[str, list[SurfaceUse]] = {}

    def enter(self, surface: str, use: SurfaceUse) -> None:
        for other in self._open.setdefault(surface, []):
            if other.owner != use.owner:
                other.others[use.owner] = use.label()
                use.others[other.owner] = other.label()
        self._open[surface].append(use)

    def leave(self, surface: str, use: SurfaceUse) -> None:
        uses = self._open.get(surface, [])
        if use in uses:
            uses.remove(use)
        if not uses:
            self._open.pop(surface, None)

    @contextmanager
    def using(self, surface: str, use: SurfaceUse) -> Iterator[None]:
        self.enter(surface, use)
        try:
            yield
        finally:
            self.leave(surface, use)

    def users(self, surface: str) -> list[dict[str, str]]:
        """The runs and chats using ``surface`` right now, each once."""
        return list({u.owner: u.label() for u in self._open.get(surface, [])}.values())


class Turns:
    """One run at a time on a system whose conversations share state: side by side, two runs would read
    each other's messages. Keys as in :class:`PacingPool`."""

    def __init__(self) -> None:
        self._locks: weakref.WeakValueDictionary[str, asyncio.Lock] = weakref.WeakValueDictionary()
        self._holders: dict[str, str] = {}
        self._waiting: dict[str, list[str]] = {}

    def ahead(self, key: str | None) -> list[str]:
        """Whoever comes before the next one that asks for the system: who has it, then who waits."""
        holder = self.holder(key)
        return [*([holder] if holder else []), *self._waiting.get(key or "", [])]

    def holder(self, key: str | None) -> str | None:
        """The name of the run that has the system to itself right now."""
        return self._holders.get(key or "")

    @asynccontextmanager
    async def take(
        self, keys: Iterable[str], name: str, waiting: Callable[[str], None] | None = None
    ) -> AsyncIterator[None]:
        """Hold every system in ``keys``, waiting for those in use (``waiting`` gets the holder's name). Taken
        in one order, so two runs that need the same systems never wait for each other."""
        async with AsyncExitStack() as stack:
            for key in sorted(set(keys)):
                lock = self._locks.get(key)
                if lock is None:
                    lock = self._locks[key] = asyncio.Lock()
                if lock.locked() and waiting is not None:
                    waiting(self._holders.get(key, "another run"))
                queue = self._waiting.setdefault(key, [])
                queue.append(name)
                try:
                    await stack.enter_async_context(lock)
                finally:
                    queue.remove(name)
                    if not queue and self._waiting.get(key) is queue:
                        del self._waiting[key]
                self._holders[key] = name
                stack.callback(self._holders.pop, key, None)
            yield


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
