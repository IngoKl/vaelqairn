"""Exceptions that keep a run from starting or stop it cleanly. A leaf module (no imports of its own), so
modules and the security layer can catch them without importing the engine."""

from __future__ import annotations


class LaunchError(ValueError):
    """A run, a chat or a connection cannot be started as asked: the message tells the user what to fix."""


class NotFoundError(LookupError):
    """The run, result or project an id names does not exist (any more)."""


class RequestCapReached(Exception):
    """Raised when a run hits its ``max_total_requests`` safety cap."""


class TokenCapReached(RequestCapReached):
    """Raised when a run has used its ``max_total_tokens``. A kind of :class:`RequestCapReached`, so
    every place that stops cleanly at the request cap stops here too."""


class FailureStreak(RequestCapReached):
    """Raised when a run stops after too many identical failures in a row (``stop_after_failures``).
    A kind of :class:`RequestCapReached`, so every place that stops cleanly at the cap stops here."""
