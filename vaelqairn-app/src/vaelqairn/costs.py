"""Money for tokens, from the prices the user typed in (per 1 million input and output tokens).

No price is shipped. An empty price means "unknown", not zero: tokens without one are left out of a sum,
and the sum says how much is missing. Reasoning billed separately, cached-input discounts, minimum
charges, images and tool fees are not modelled."""

from __future__ import annotations

from typing import Any

#: Price per 1 million (input, output) tokens; ``None``: no price.
Price = tuple[float | None, float | None]

PRICE_FIELDS = ("price_input", "price_output")
PER_TOKENS = 1_000_000


def price_of(defaults: dict[str, Any] | None, fallback: Price = (None, None)) -> Price:
    """The prices in a target's (or surface's, or snapshot's) ``defaults``; a side without one takes
    ``fallback``'s."""
    given = defaults or {}
    pi, po = (
        float(v) if isinstance(v := given.get(k), (int, float)) else f
        for k, f in zip(PRICE_FIELDS, fallback, strict=True)
    )
    return pi, po


def cost_of(tokens_in: int, tokens_out: int, price: Price) -> tuple[float | None, bool]:
    """``(amount, complete)``: what the priced tokens cost (``None``: none of them has a price), and
    whether every token has one."""
    sides = [(n, p) for n, p in zip((tokens_in, tokens_out), price, strict=True) if n]
    if not sides:
        return (0.0 if any(p is not None for p in price) else None), True
    priced = [n * p / PER_TOKENS for n, p in sides if p is not None]
    return (sum(priced) if priced else None), len(priced) == len(sides)


def money(amount: float, currency: str = "") -> str:
    """``USD 1,234.50``; small amounts keep four decimals, so that a cheap run does not read as free."""
    if 0 < amount < 0.0001:
        text = "<0.0001"
    else:
        text = f"{amount:,.2f}"
        if 0 < amount < 1:
            # At least two decimals: 0.5 reads "0.50", 0.0023 stays "0.0023".
            text = f"{amount:.4f}".rstrip("0")
            text += "0" * max(0, 4 - len(text))
    return f"{currency} {text}" if currency else text
