"""The phases of a session, each a module of its own.

**Explore**, **Accounts** and **Connect** come first in a session on a web application. **Profile** measures every
target with the recon modules. **Understand** talks to each assistant, describes the application and writes the test
plan. **Test** runs the plan and revises it after every result. **Document** writes the test log. A phase leaves in the
session's state what it finished, so a session that was interrupted skips it."""

from __future__ import annotations

from collections.abc import Awaitable, Callable

from vaelqairn.autopilot.accounts import accounts
from vaelqairn.autopilot.connect import connect
from vaelqairn.autopilot.document import document
from vaelqairn.autopilot.explore import explore
from vaelqairn.autopilot.flight import Flight
from vaelqairn.autopilot.profile import profile
from vaelqairn.autopilot.testing import test
from vaelqairn.autopilot.understand import understand

HANDLERS: dict[str, Callable[[Flight], Awaitable[None]]] = {
    "explore": explore,
    "accounts": accounts,
    "connect": connect,
    "profile": profile,
    "understand": understand,
    "test": test,
    "document": document,
}
