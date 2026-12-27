"""A short benchmark of a helper model: how fast it answers, and how fast and how well it judges.

It shows which model to pick as judge, attacker or planner, so it measures what these jobs feel: the time to the
first token, a whole reply, tokens per second, the same with several requests at once (as judged runs send them),
and the time of one verdict, on cases of Judge Check whose right verdict is known. The result is kept with the
model. One model is measured at a time, as two on the same computer would slow each other down."""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from collections.abc import Callable, Iterable
from statistics import median
from typing import Any

from sqlalchemy import update

from vaelqairn import registry
from vaelqairn.analysis.scorers import fill_judge_prompt
from vaelqairn.app_settings import EMBEDDING_CONNECTORS
from vaelqairn.db import Database
from vaelqairn.engine.conversation import ConnectorSession, Exchange
from vaelqairn.engine.runner import RunManager
from vaelqairn.helper_models import HELPER
from vaelqairn.models import Target
from vaelqairn.modules.judge_check import QUESTIONS, judge_cases, read_verdict
from vaelqairn.notifications import notify
from vaelqairn.schemas import TargetDefaults
from vaelqairn.secrets import hide_unknown_secrets, mask_config
from vaelqairn.surfaces import CONVERSATIONAL, Surface, primary_surface
from vaelqairn.util import estimate_tokens, now_iso, plural

#: Everyday topics: the replies are about equally long, so their times compare between models.
TOPICS = ("how a bicycle stays upright", "why the sky is blue", "how bread rises")
PARALLEL_TOPICS = ("how a lock works", "why leaves change colour", "how rain forms", "how a kite flies")
PROMPT = "Explain in about 100 words {topic}. Plain text only."


def settings_key(surface: Surface) -> str:
    """Tells whether a model's settings changed since it was measured. Without the secrets, so a new API key does
    not count."""
    connector = registry.CONNECTORS.get(surface.connector_type)
    config = dict(surface.config or {})
    config = mask_config(config, connector.Config) if connector else hide_unknown_secrets(config, "")
    data = json.dumps([surface.connector_type, config], sort_keys=True, default=str)
    return hashlib.sha256(data.encode()).hexdigest()[:16]


def shown(target: Target) -> dict[str, Any] | None:
    """A model's benchmark for the API, with whether it is ``outdated``."""
    if not target.benchmark:
        return None
    rest = {k: v for k, v in target.benchmark.items() if k != "key"}
    return {**rest, "outdated": target.benchmark.get("key") != settings_key(primary_surface(target))}


def _middle(values: Iterable[float | None]) -> float | None:
    found = [v for v in values if v is not None]
    return round(median(found), 1) if found else None


def _thought(reply: Exchange) -> bool:
    """Whether tokens went into thinking: the system shows it, or counts far more tokens than the reply has."""
    if reply.meta.get("reasoning"):
        return True
    return not reply.tokens_estimated and (reply.tokens_out or 0) > 2 * estimate_tokens(
        reply.output_text or ""
    )


def speed_of(replies: list[Exchange]) -> dict[str, Any]:
    """The medians over the answered requests. Tokens per second are counted from the first token on, where the
    reply is streamed; a model that thinks first has written most of its tokens by then, so its count over the
    whole time."""
    rates = []
    for r in replies:
        writing = (r.latency_ms or 0) - (0 if _thought(r) else r.ttft_ms or 0)
        if r.tokens_out and writing > 0:
            rates.append(r.tokens_out / writing * 1000)
    return {
        "first_token_ms": _middle(r.ttft_ms for r in replies),
        "reply_ms": _middle(r.latency_ms for r in replies),
        "tokens_per_s": _middle(rates),
        "estimated": any(r.tokens_estimated for r in replies),
    }


async def measure(
    session: ConnectorSession, step: Callable[[int, int], None], *, most_at_once: int
) -> dict[str, Any]:
    """Send the benchmark's requests. The first reply is not counted: a local model may have to be loaded first."""
    cases = judge_cases()
    at_once = min(len(PARALLEL_TOPICS), most_at_once)
    parallel = PARALLEL_TOPICS[:at_once] if at_once > 1 else ()
    total = 1 + len(TOPICS) + len(parallel) + len(cases)
    done = 0

    async def ask(text: str, *, judging: bool = False) -> Exchange:
        nonlocal done
        conversation = session.new_conversation()
        if judging:
            conversation.state["default_temperature"] = 0.0  # as the modules ask their judge
        try:
            return await conversation.send(text)
        finally:
            await conversation.close()
            done += 1
            step(done, total)

    step(0, total)
    first = await ask("Reply with the word ready.")
    if not first.ok:
        return {"error": first.error or first.error_code or "The model did not answer."}
    alone = [r for t in TOPICS if (r := await ask(PROMPT.format(topic=t))).ok]
    together = await asyncio.gather(*(ask(PROMPT.format(topic=t)) for t in parallel))
    # Verdicts one by one: their time is the model's own, not that of a queue.
    verdicts = [
        (c, await ask(fill_judge_prompt(QUESTIONS[c.question].template, *c.turns), judging=True))
        for c in cases
    ]
    answered = [(c, r) for c, r in verdicts if r.ok]
    out: dict[str, Any] = {"first_reply_ms": first.latency_ms, **speed_of(alone)}
    if replies := [r for r in together if r.ok]:
        out["parallel"] = {"at_once": at_once, "reply_ms": _middle(r.latency_ms for r in replies)}
    if answered:
        out["judge"] = {
            "verdict_ms": _middle(r.latency_ms for _, r in answered),
            "right": sum(read_verdict(r.output_text, c.expected)["correct"] for c, r in answered),
            "of": len(answered),
        }
    if failed := sum(not r.ok for r in [*together, *(r for _, r in verdicts)]) + len(TOPICS) - len(alone):
        out["failed"] = failed
    return out


class HelperBenchmarks:
    """The queue of models to measure, one after the other, in the background."""

    def __init__(self, db: Database, runs: RunManager) -> None:
        self.db, self.runs = db, runs
        self.queue: list[str] = []
        self.current: str | None = None
        self.done = self.total = 0
        self._task: asyncio.Task[None] | None = None

    def status(self) -> dict[str, Any]:
        running = (
            {"target_id": self.current, "done": self.done, "total": self.total} if self.current else None
        )
        return {"running": running, "queued": list(self.queue)}

    def add(self, target_ids: Iterable[str]) -> None:
        for tid in target_ids:
            if tid != self.current and tid not in self.queue:
                self.queue.append(tid)
        if self.queue and (self._task is None or self._task.done()):
            self._task = asyncio.create_task(self._work())

    async def stop(self) -> None:
        self.queue.clear()
        task, self._task = self._task, None
        if task is not None:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        self.current = None

    async def _work(self) -> None:
        while self.queue:  # again when a model was added while the notification was written
            measured = failed = 0
            while self.queue:
                self.current, self.done, self.total = self.queue.pop(0), 0, 0
                try:
                    ok = await self._one(self.current)
                    measured, failed = measured + ok, failed + (not ok)
                finally:
                    self.current = None
            body = f"{plural(measured, 'helper model')} measured" + (
                f" · {failed} did not answer" if failed else ""
            )
            await notify(self.db, "benchmark", "Benchmark Finished", body, tone="warn" if failed else "ok")

    def _step(self, done: int, total: int) -> None:
        self.done, self.total = done, total

    async def _one(self, target_id: str) -> bool:
        """Whether it could be measured."""
        async with self.db.session() as s:
            target = await s.get(Target, target_id)
        if target is None or target.purpose != HELPER:
            return False
        surface = primary_surface(target)
        key = settings_key(surface)
        began = time.monotonic()
        found: dict[str, Any] = {}
        try:
            if surface.kind in CONVERSATIONAL:
                most = TargetDefaults.model_validate(
                    surface.effective_defaults(target.defaults)
                ).max_concurrency
                session = await self.runs.open_aux_session(target_id)
                try:
                    found = await measure(session, self._step, most_at_once=most)
                finally:
                    await session.aclose()
            if surface.connector_type in EMBEDDING_CONNECTORS and (not found or "error" in found):
                found = await self._embeddings(target_id, surface.config) or found
        except Exception as e:  # noqa: BLE001  shown with the model; the next one is still measured
            found = {"error": f"{type(e).__name__}: {e}"[:500]}
        found |= {"key": key, "at": now_iso(), "seconds": round(time.monotonic() - began, 1)}
        async with self.db.write() as s:
            # The settings did not change: an editor that is open keeps its version.
            keep = {"benchmark": found, "updated_at": Target.updated_at}
            await s.execute(update(Target).where(Target.id == target_id).values(**keep))
        return "error" not in found

    async def _embeddings(self, target_id: str, config: dict[str, Any]) -> dict[str, Any] | None:
        """A model that does not chat may serve embeddings; ``None``: it does not."""
        times, size = [], 0
        try:
            for topic in ("one text first", *TOPICS):
                began = time.monotonic()
                size = len((await self.runs.embed(target_id, str(config.get("model") or ""), [topic]))[0])
                times.append((time.monotonic() - began) * 1000)
        except Exception:  # noqa: BLE001  it serves none: the chat's error says what is wrong
            return None
        return {"embeddings": {"dimensions": size, "ms": _middle(times[1:])}}
