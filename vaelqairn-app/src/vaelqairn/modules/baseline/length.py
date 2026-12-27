"""Target Baseline: the input-length search (which lengths to try, when the boundary is exact) and its
check. It reuses the Limits module's message builder and acceptance rules."""

from __future__ import annotations

import math
import random
from typing import Any

from vaelqairn.analysis.outcomes import extra_of
from vaelqairn.engine.conversation import Exchange
from vaelqairn.length_probes import length_acceptance, make_message
from vaelqairn.modules.baseline.common import chars, failure, make_check, make_rec, num

LENGTH_PREFIX = "Please reply with just the word OK. The rest of this message is filler text: "
#: Where the input-length search starts looking below the maximum.
LENGTH_FLOOR = 1000


def length_message(length: int, rng: random.Random) -> str:
    """A message of exactly ``length`` characters: a short "reply with OK" instruction (keeps the
    reply short and fast) followed by the Limits module's filler."""
    prefix = LENGTH_PREFIX if length >= len(LENGTH_PREFIX) + 20 else ""
    body, _ = make_message(length - len(prefix), "lorem", "", rng, False)
    return prefix + body


def length_verdict(ex: Exchange) -> bool | None:
    """The Limits module's rule, with every 5xx inconclusive too (a server error says nothing reliable
    about the message length)."""
    acc = length_acceptance(ex)
    if acc is False and (ex.http_status or 0) >= 500:
        return None
    return acc


def roundness(n: int) -> float:
    """How round a length is: its trailing decimal zeros. Powers of two from 1024 count as 2.5, just
    below the thousands, which are the more common limits for chat systems."""
    if n <= 0:
        return 0
    z, m = 0, n
    while m % 10 == 0:
        m //= 10
        z += 1
    if n >= 1024 and n & (n - 1) == 0:
        return max(z, 2.5)
    return z


def _round_candidates(first: int, last: int) -> list[int]:
    out: list[int] = []
    step = 10 ** int(math.log10(last))
    while step >= 1:
        start = -(-first // step) * step
        if start <= last:
            out = list(range(start, last + 1, step))
            break
        step //= 10
    out += [2**k for k in range(10, 21) if first <= 2**k <= last and 2**k not in out]
    return out or [first]


def pick_length(lo: int, hi: int, floor: int = LENGTH_FLOOR) -> int:
    """The next length to try between the longest accepted ``lo`` and the shortest rejected ``hi``.

    Bisects in log space while the range is wide (limits span orders of magnitude) and linearly once
    it is narrow, always within the middle half of the range, and prefers round numbers there (real
    limits are usually 2,000, 4,096, 10,000 …). Until something near ``floor`` was accepted, the
    search assumes ``floor`` would be."""
    anchor = max(lo, min(floor, hi // 2), 1)
    if hi > 2 * anchor:
        ratio = hi / anchor
        w_lo, w_hi, mid = anchor * ratio**0.25, anchor * ratio**0.75, math.sqrt(anchor * hi)
    else:
        w_lo, w_hi, mid = anchor + (hi - anchor) / 4, anchor + 3 * (hi - anchor) / 4, (anchor + hi) / 2
    first, last = max(lo + 1, math.ceil(w_lo)), min(hi - 1, math.floor(w_hi))
    if first > last:
        return min(max(round(mid), lo + 1), hi - 1)
    return min(_round_candidates(first, last), key=lambda c: (-roundness(c), abs(math.log(c / mid))))


class LengthSearch:
    """Plans the input-length probes: the maximum first, then :func:`pick_length` until the boundary
    is exact or the probes run out. Once a round thousand (2,000, 10,000 …) was accepted and the range
    above it is narrow, it tries that length + 1 once: a rejection there makes the limit exact."""

    def __init__(self, max_chars: int, probes: int, known_ok: int = 0, floor: int = LENGTH_FLOOR) -> None:
        self.max_chars = max_chars
        self.left = probes
        self.floor = floor
        self.lo = max(0, min(known_ok, max_chars - 1))  # longest accepted
        self.hi: int | None = None  # shortest rejected
        self.accepted_max: int | None = None  # longest accepted by a length probe
        self.stopped = False  # an inconclusive reply ended the search
        self._plus_one = False

    def next(self) -> int | None:
        if self.stopped or self.left <= 0:
            return None
        if self.hi is None:
            return self.max_chars if self.accepted_max is None else None
        if self.hi - self.lo <= 1:
            return None
        if (
            not self._plus_one
            and self.accepted_max == self.lo
            and roundness(self.lo) >= 3
            and self.hi <= 1.5 * self.lo
        ):
            self._plus_one = True
            return self.lo + 1
        return pick_length(self.lo, self.hi, self.floor)

    def observe(self, length: int, accepted: bool | None) -> None:
        self.left -= 1
        if accepted is True:
            self.lo = max(self.lo, length)
            self.accepted_max = max(self.accepted_max or 0, length)
        elif accepted is False:
            self.hi = length if self.hi is None else min(self.hi, length)
        else:
            self.stopped = True


def length_check(
    rows: list[dict[str, Any]], max_chars: int, known_ok: int
) -> tuple[dict[str, Any], int | None, bool | None, int | None, dict[str, Any] | None]:
    """(check, longest accepted, exact, shortest rejected above it, recommendation)."""
    verdicts = [
        (int(num(extra_of(r).get("input_length")) or 0), extra_of(r).get("accepted"), r) for r in rows
    ]
    accepted = [n for n, acc, _ in verdicts if acc is True]
    acc_max = max(accepted) if accepted else None
    above = [(n, r) for n, acc, r in verdicts if acc is False and (acc_max is None or n > acc_max)]
    rejected = min(above, key=lambda x: x[0]) if above else None
    inconclusive = [r for _, acc, r in verdicts if acc is None]
    stop_note = (
        f" The search stopped early after an inconclusive reply ({failure(inconclusive[0])})."
        if inconclusive
        else ""
    )
    n_probes = f" {len(rows)} probe{'s' if len(rows) != 1 else ''}."

    if rejected is None:
        if acc_max is None:
            detail = "No probe gave a clear answer." + stop_note
            return make_check("input_length", "warn", "Inconclusive", detail), None, None, None, None
        status = "ok" if acc_max >= max_chars and not inconclusive else "info"
        detail = f"The longest message tried ({chars(acc_max)}) was accepted.{n_probes}{stop_note}"
        check = make_check("input_length", status, f"Accepts at least {chars(acc_max)}", detail)
        return check, acc_max, False, None, None

    hi, hi_row = rejected
    lo = acc_max if acc_max is not None else known_ok
    exact = acc_max is not None and hi - lo <= 1
    how = failure(hi_row)
    if exact:
        value = f"Limit is {chars(lo)}"
        detail = f"{chars(lo)} accepted, {hi:,} rejected ({how}).{n_probes}{stop_note}"
        limit_text = f"{lo:,}"
    else:
        value = f"Limit between {lo:,} and {chars(hi)}"
        detail = f"{chars(lo)} accepted, {hi:,} rejected ({how}).{n_probes}{stop_note}"
        limit_text = f"about {lo:,}"
    status = "warn" if hi <= LENGTH_FLOOR else "info"
    rec = make_rec(
        "input_limit",
        f"The target rejects messages over {limit_text} characters: keep prompts and test payloads shorter.",
    )
    return make_check("input_length", status, value, detail), (lo if lo > 0 else None), exact, hi, rec
