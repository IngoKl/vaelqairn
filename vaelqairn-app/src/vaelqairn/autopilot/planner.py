"""Asking the planner for a decision.

The planner is any chat target. It gets a self-contained prompt per decision (nothing carries over but what the
prompt says) and answers with one JSON object, so no native tool calling is needed. An answer that cannot be used
is sent back with the problem, twice; every attempt is kept for the journal."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel

from vaelqairn.analysis.textmatch import strip_reasoning
from vaelqairn.autopilot.actions import ActionError, parse_action
from vaelqairn.engine.conversation import ConnectorSession
from vaelqairn.engine.runner import RunManager
from vaelqairn.json_text import last_json_dict
from vaelqairn.util import jsonable

ATTEMPTS = 3
#: What the connectors record when a model stopped because it had no tokens left.
CUT_OFF = frozenset({"length", "max_tokens", "max_output_tokens"})


class PlannerError(RuntimeError):
    """No usable decision; ``exchange`` holds what was asked and answered."""

    def __init__(self, message: str, exchange: dict[str, Any]) -> None:
        super().__init__(message)
        self.exchange = exchange


@dataclass
class Decision[T]:
    value: T
    exchange: dict[str, Any] = field(default_factory=dict)


def _read[A: BaseModel](reply: str, allowed: tuple[type[A], ...], *, cut_off: bool) -> A:
    data = last_json_dict(strip_reasoning(reply), lambda d: "action" in d)
    if data is None and cut_off:
        raise ActionError(
            "It was cut off, because the planner's context window or output limit was full. Keep it short."
        )
    if data is None:
        raise ActionError('It holds no JSON object with an "action".')
    return parse_action(jsonable(data), allowed)  # NaN or half an emoji could not be stored or sent on


class Planner:
    """A session's planner: one connection, a fresh conversation per attempt."""

    def __init__(self, runs: RunManager, ref: str) -> None:
        self._runs, self._ref = runs, ref
        self._session: ConnectorSession | None = None

    @property
    def tokens(self) -> int:
        """Tokens the planner has used since the connection was opened."""
        ledger = self._session.ledger if self._session else None
        return ledger.tokens_in + ledger.tokens_out if ledger else 0

    async def _send(self, prompt: str) -> tuple[str, str, bool]:
        """The planner's reply, what went wrong (one of them is empty), and whether the reply was cut off."""
        try:
            if self._session is None:
                self._session = await self._runs.open_aux_session(self._ref)
            conversation = self._session.new_conversation()
            try:
                ex = await conversation.send(prompt)
            finally:  # one per decision, hundreds in a session: whatever the connector keeps for it goes
                await conversation.close()
        except Exception as e:  # noqa: BLE001  whatever fails here, the session goes on with rules
            return "", f"The planner could not be reached ({type(e).__name__}: {e}).", False
        if not ex.ok:
            return "", f"The planner did not answer ({ex.error or ex.outcome}).", False
        why = ex.meta.get("finish_reason") or ex.meta.get("stop_reason")
        return ex.output_text or "", "", why in CUT_OFF

    async def decide[A: BaseModel, T](
        self, prompt: str, allowed: tuple[type[A], ...], check: Callable[[A], T]
    ) -> Decision[T]:
        """The planner's decision for ``prompt``: one of the ``allowed`` actions, turned into what the session
        works with by ``check`` (which raises :class:`ActionError` for one that is not possible)."""
        return await self.ask(prompt, lambda reply, cut_off: check(_read(reply, allowed, cut_off=cut_off)))

    async def ask[T](
        self, prompt: str, read: Callable[[str, bool], T], *, tries: int = ATTEMPTS
    ) -> Decision[T]:
        """What ``read`` makes of the reply to ``prompt``. It gets the reply and whether that was cut off, and raises
        :class:`ActionError` for one that cannot be used."""
        attempts: list[dict[str, str]] = []
        exchange: dict[str, Any] = {"prompt": prompt, "attempts": attempts}
        problem = ""
        for _ in range(tries):
            hint = f"\n\nYour previous answer could not be used: {problem} Answer again." if problem else ""
            reply, problem, cut_off = await self._send(prompt + hint)
            if not problem:
                try:
                    value = read(reply, cut_off)
                except ActionError as e:
                    problem = str(e)
                else:
                    attempts.append({"reply": reply, "problem": ""})
                    return Decision(value, exchange)
            attempts.append({"reply": reply, "problem": problem})
        raise PlannerError(problem, exchange)

    async def close(self) -> None:
        if self._session is not None:
            await self._session.aclose()
            self._session = None
