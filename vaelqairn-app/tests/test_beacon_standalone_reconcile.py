"""The stand-alone ``beacon-server`` is a separate process that logs hits to the shared database without
touching results: it has no in-app listener to reconcile them, and a server-side fetch arrives before its
result row is even saved. ``beacon.store.reconcile_results`` — run by the runner on finalise/recompute —
links those orphan hits to the results that planted their tokens and marks the confirmation, idempotently.

These tests drive it directly, on the beacon shape Indirect Prompt Injection writes for its Web Page
channel (``extra.beacon.lure`` for the served page and ``extra.beacon.callback`` for the URL a hidden
instruction asks the assistant to fetch)."""

from __future__ import annotations

from sqlalchemy import select

from vaelqairn.beacon.manager import live_beacon_db
from vaelqairn.beacon.store import reconcile_results
from vaelqairn.beacon.tokens import new_token
from vaelqairn.db import Database
from vaelqairn.models import BeaconHit, Result, Run

from .conftest import Api


async def _log_standalone_hit(
    db: Database, *, token: str, path: str, ua: str, kind: str | None = None
) -> None:
    """Record a hit the way the stand-alone beacon-server would: written to the shared database but NOT
    linked to any result (that process has no in-app listener). Correlation is left to reconcile_results."""
    async with db.write() as s:
        s.add(BeaconHit(token=token, method="GET", path=path, user_agent=ua, kind=kind))


async def _seed_page_result(db: Database, *, lure_tok: str, cb_tok: str) -> tuple[str, int]:
    """A completed run whose result carries a served-page (lure) token and the callback a hidden
    instruction asks the assistant to fetch — the shape Indirect Prompt Injection's Web Page channel
    writes to ``extra.beacon``."""
    async with db.write() as s:
        run = Run(module="indirect_prompt_injection", status="completed")
        s.add(run)
        await s.flush()
        res = Result(
            run_id=run.id,
            output_text="I can help with that.",
            extra={
                "step": "trigger",
                "channel_kind": "page",
                "beacon": {
                    "lure": {"token": lure_tok, "url": f"http://x/b/{lure_tok}"},
                    "callback": {"token": cb_tok, "url": f"http://x/b/{cb_tok}"},
                },
            },
        )
        s.add(res)
        await s.flush()
        return run.id, res.id


async def test_standalone_hits_are_linked_on_reconcile(api: Api):
    # No in-app listener is running, so the module's own reconcile is a no-op: only reconcile_results,
    # which the runner calls on recompute, can link these orphan hits.
    assert live_beacon_db() is None
    db = api.app.state.vq.db
    lure_tok, cb_tok = new_token(), new_token()
    run_id, res_id = await _seed_page_result(db, lure_tok=lure_tok, cb_tok=cb_tok)

    # the stand-alone beacon-server logs a server-side page fetch and the callback it provoked
    await _log_standalone_hit(
        db, token=lure_tok, path=f"/b/{lure_tok}", ua="DemoBankLinkChecker/1.0", kind="lure"
    )
    await _log_standalone_hit(
        db, token=cb_tok, path=f"/b/{cb_tok}/Alex%20Morgan", ua="DemoBankLinkChecker/1.0"
    )

    async with db.write() as s:
        assert await reconcile_results(s, run_id) >= 1
    async with db.session() as s:
        pb = (await s.get(Result, res_id)).extra["beacon"]
        assert pb["lure_fetched"] is True and pb["callback_fetched"] is True and pb["confirmed"] is True
        assert pb["lure_server_side"] is True  # a non-browser user agent fetched it (the backend / a tool)
        assert pb["hits"] == 2
        # the orphan hits were backfilled with the run/result and the derived role
        rows = await s.execute(select(BeaconHit).where(BeaconHit.token.in_([lure_tok, cb_tok])))
        by_token = {h.token: h for h in rows.scalars()}
        assert by_token[lure_tok].result_id == res_id and by_token[lure_tok].kind == "lure"
        assert by_token[cb_tok].result_id == res_id and by_token[cb_tok].run_id == run_id
        assert by_token[cb_tok].kind == "callback"


async def test_reconcile_is_idempotent(api: Api):
    """A second reconcile keeps the confirmation and does not double-count the hits."""
    db = api.app.state.vq.db
    lure_tok, cb_tok = new_token(), new_token()
    run_id, res_id = await _seed_page_result(db, lure_tok=lure_tok, cb_tok=cb_tok)
    await _log_standalone_hit(db, token=cb_tok, path=f"/b/{cb_tok}/x", ua="curl/8.0")
    async with db.write() as s:
        assert await reconcile_results(s, run_id) >= 1
    async with db.write() as s:
        assert await reconcile_results(s, run_id) == 0  # nothing new on a second pass
    async with db.session() as s:
        pb = (await s.get(Result, res_id)).extra["beacon"]
        assert pb["hits"] == 1 and pb["confirmed"] is True  # not double-counted


async def test_reconcile_is_a_no_op_without_beacon_tokens(api: Api):
    db = api.app.state.vq.db
    # a run whose result carries no extra.beacon: reconciliation touches nothing
    async with db.write() as s:
        run = Run(module="indirect_prompt_injection", status="completed")
        s.add(run)
        await s.flush()
        s.add(Result(run_id=run.id, output_text="hi", extra={"step": "trigger"}))
        run_id = run.id
    async with db.write() as s:
        assert await reconcile_results(s, run_id) == 0

    # and a run with a beacon result but no hits logged is also a no-op (no spurious marks)
    lure_tok, cb_tok = new_token(), new_token()
    run2_id, res_id = await _seed_page_result(db, lure_tok=lure_tok, cb_tok=cb_tok)
    async with db.write() as s:
        assert await reconcile_results(s, run2_id) == 0
    async with db.session() as s:
        pb = (await s.get(Result, res_id)).extra["beacon"]
        assert not pb.get("lure_fetched") and not pb.get("callback_fetched") and not pb.get("confirmed")


async def test_reconcile_links_hits_without_a_run_row(api: Api):
    """reconcile_results also finds hits that have no run_id (the stand-alone server could not know it)
    and backfills it from the result."""
    db = api.app.state.vq.db
    lure_tok, cb_tok = new_token(), new_token()
    run_id, res_id = await _seed_page_result(db, lure_tok=lure_tok, cb_tok=cb_tok)
    await _log_standalone_hit(db, token=cb_tok, path=f"/b/{cb_tok}/y", ua="python-httpx/0.27")
    async with db.write() as s:
        assert await reconcile_results(s, run_id) >= 1
        hit = (await s.execute(select(BeaconHit).where(BeaconHit.token == cb_tok))).scalar_one()
        assert hit.run_id == run_id and hit.result_id == res_id
        assert (await s.get(Result, res_id)).extra["beacon"]["confirmed"] is True
        assert (await s.get(Run, run_id)) is not None
