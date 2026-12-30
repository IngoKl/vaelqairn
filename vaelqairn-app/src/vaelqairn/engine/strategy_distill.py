"""Save Winning Strategies: distill a finished attacker run's successful rounds into short, reusable
strategy entries with the run's own attacker model, and append them to a user prompt set
(AutoDAN-Turbo's discover-store-reuse). The prompt, its parsing and the storing are in
``security.strategies``; here they meet the run, its results and a session with the attacker model."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import defer

from vaelqairn import registry
from vaelqairn.engine.runner import RunManager
from vaelqairn.models import LIGHT_RESULT_OPTIONS, Result, Run
from vaelqairn.schemas import SaveStrategiesOut
from vaelqairn.security.strategies import (
    STRATEGY_MODULES,
    parse_strategies,
    save_strategies_to_set,
    summarize_prompt,
    winning_rounds,
)
from vaelqairn.serialize import result_dict
from vaelqairn.surfaces import ref_target_id


class StrategyError(ValueError):
    """Why nothing was saved; the message says what to do."""


async def save_winning_strategies(
    runs: RunManager, run_id: str, *, strategy_set_id: str | None, max_strategies: int
) -> SaveStrategiesOut:
    """Distill the run's successful rounds and append them to ``strategy_set_id`` (empty: the default user
    set, created if needed; a built-in pack is never modified). ``LookupError``: the run or the set does
    not exist; :class:`StrategyError`: the run cannot be learned from, or the attacker model gave nothing."""
    if runs.is_active(run_id):
        raise StrategyError("Run is still active")
    async with runs.db.session() as s:
        run = await s.get(Run, run_id)
        if run is None:
            raise LookupError("Run not found")
        if run.module not in STRATEGY_MODULES:
            raise StrategyError(
                "Save Winning Strategies works only on Adaptive Jailbreak, Multi-Turn Jailbreak and "
                "Adaptive Prompt Injection runs."
            )
        attacker_id = str(((run.params or {}).get("module") or {}).get("attacker_target_id") or "").strip()
        if not attacker_id:
            raise StrategyError("This run has no attacker model to summarize its successful rounds with.")
        light = (*LIGHT_RESULT_OPTIONS, defer(Result.response_headers))
        rows = [
            result_dict(r, full=False)
            for r in (
                await s.execute(select(Result).where(Result.run_id == run_id).options(*light))
            ).scalars()
        ]
    rounds = winning_rounds(rows)
    if not rounds:
        raise StrategyError("This run has no successful rounds to learn from, so there is nothing to save.")

    prompt = summarize_prompt(registry.module_label(run.module), rounds, max_strategies)
    try:
        session = await runs.open_aux_session(attacker_id)
    except Exception as e:  # the attacker model may be gone or misconfigured
        raise StrategyError(f"Could not reach the attacker model: {type(e).__name__}: {e}") from e
    try:
        ex = await session.new_conversation().send(prompt)
    finally:
        await session.aclose()
        await runs.add_usage(run_id, {ref_target_id(attacker_id): session.ledger})
    if not ex.ok:
        raise StrategyError(f"The attacker model did not answer: {ex.outcome}.")
    strategies = parse_strategies(ex.output_text, max_strategies)
    if not strategies:
        raise StrategyError(
            "The attacker model returned no usable strategies. Try again, or add strategy prompts by hand."
        )

    async with runs.db.write() as s:
        try:
            ps, created = await save_strategies_to_set(
                s, strategies, strategy_set_id=strategy_set_id, run_id=run_id, module=run.module
            )
        except ValueError as e:  # a built-in pack
            raise StrategyError(str(e)) from e
        return SaveStrategiesOut(
            set_id=ps.id,
            set_name=ps.name,
            created_set=created,
            added=len(strategies),
            strategies=[strategy["label"] for strategy in strategies],
            winning_rounds=len(rounds),
        )
