"""What a session remembers between its steps (``autopilot_sessions.state``), so that it can go on where the app
stopped. Every key is written by the phase or module named with it; ``Flight`` saves the whole after each step."""

from __future__ import annotations

from typing import Any, TypedDict

#: Keys whose values are ids or come from fixed lists (see ``journal.FIXED``).
FIXED_KEYS = frozenset({"done", "met", "unreachable", "chats"})
#: Keys whose values name an account as the user did (label, role, user name) or describe an element of a page to
#: find it again. A session goes on by comparing them, so they are kept as they are (see ``journal.FIXED``).
NAMED_KEYS = frozenset(
    {"as", "account", "second", "owner", "reader", "label", "role", "username", "input", "openers"}
)
#: Keys whose values are addresses: host and path are kept as they are (see ``journal.ADDRESSES``).
ADDRESS_KEYS = frozenset({"url", "start", "key", "api", "hosts_tried"})
#: The key of ``spent`` under which the requests are counted that the session sent itself, in no run and no chat.
DIRECT = "direct"


class Spent(TypedDict):
    requests: int
    tokens: int


class SessionState(TypedDict, total=False):
    # --- the session as a whole (``flight``, ``manager``) ---
    #: The phases that are finished.
    done: list[str]
    #: Target id → name, also for targets that were deleted since.
    names: dict[str, str]
    #: What the user told the planner on the way.
    guidance: list[str]
    #: Working time so far, and the tokens of planner and writer before the last interruption.
    seconds: int
    planner_tokens: int
    #: Run or chat id → what it used; :data:`DIRECT` → the session's own requests.
    spent: dict[str, Spent]
    #: Target id → the session's chat with it.
    chats: dict[str, str]
    #: The planner gave no usable answers: rules decide from here on.
    rules_only: bool
    # --- Explore, Accounts, Connect ---
    #: What the browser found (:func:`new_site`).
    site: dict[str, Any]
    #: Sign-ups tried.
    sign_ups: int
    #: Account label → what looking at its own pages gave (``pages``, ``ids``).
    own_data: dict[str, dict[str, Any]]
    #: The assistants that were tried, and how each endpoint is called.
    connect_done: list[str]
    endpoints: dict[str, str]
    #: Target id → the assistant and account it was made of (``assistant``, ``account``, ``name``, ``at``, ``second``).
    connected: dict[str, dict[str, Any]]
    # --- Profile, Understand ---
    #: Target id → module → ``run_id`` and ``result``.
    profiled: dict[str, dict[str, dict[str, Any]]]
    unreachable: list[str]
    #: ``None``: there is no judge to check.
    judge_ok: bool | None
    #: Target id → the questions asked and their answers; the targets that are known well enough.
    talk: dict[str, list[dict[str, str]]]
    met: list[str]
    # --- Test ---
    #: What runs suggested to run next (``Flight._suggestions``).
    suggestions: list[dict[str, Any]]
    #: The prompt sets written for the application, by module (and target and round from the second round on).
    written: dict[str, dict[str, Any]]
    #: Modules in a row the writer gave nothing usable for, and that it is not asked again.
    declined: int
    writer_declined: bool
    asked_to_finish: bool
    finish_reason: str
    #: Assistant id → the comparison group of its roles' runs.
    role_groups: dict[str, str]
    # --- for the dashboard and the test log ---
    matrix: list[dict[str, Any]]
    roles: list[dict[str, Any]]
    not_tested: list[dict[str, str]]


def new_site(start: str) -> dict[str, Any]:
    """The record of what a session found out about a web application (``state["site"]``)."""
    return {
        "start": start,
        "name": "",
        "pages": [],
        "assistants": [],
        "features": [],
        "accounts": {},
        "api": [],
        "refused": [],
    }
