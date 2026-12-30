"""Load, concurrency and longevity: pacing shared across runs, light run lists, covering indexes, CSV
meta round trips and per-run bookkeeping that must not grow with every run a server ever saw."""

from __future__ import annotations

import asyncio
import gc
import time
from pathlib import Path

import httpx
import pytest
from sqlalchemy import text

from vaelqairn.app import create_app
from vaelqairn.beacon.store import correlate_stmt
from vaelqairn.db import Database
from vaelqairn.devtools.mock_server import create_mock_app
from vaelqairn.engine.limiter import PacingPool
from vaelqairn.models import RUN_SUGGESTION_PARTS, Run
from vaelqairn.prompts.io import export_prompt_set, parse_prompt_set
from vaelqairn.settings import Settings

from .conftest import FINAL, PLUGINS, Api, fast_mock_config

OPENAI = {"base_url": "http://mock/v1", "model": "mock-1"}


class _InFlight(httpx.ASGITransport):
    """Counts the chat requests the mock system receives and the most it had in flight at once."""

    def __init__(self, app) -> None:
        super().__init__(app=app)
        self.sent = 0
        self.now = 0
        self.peak = 0

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if not request.url.path.endswith("/chat/completions"):
            return await super().handle_async_request(request)
        self.sent += 1
        self.now += 1
        self.peak = max(self.peak, self.now)
        try:
            return await super().handle_async_request(request)
        finally:
            self.now -= 1


@pytest.fixture
async def counted(tmp_path: Path):
    transport = _InFlight(create_mock_app(fast_mock_config(latency_ms=20)))
    app = create_app(Settings(data_dir=tmp_path / "data", plugins_dir=PLUGINS), transport=transport)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://vq") as client,
    ):
        yield Api(client, app), transport


async def _launch_two(api: Api, defaults: dict, prompts: int) -> list[dict]:
    t = await api.post(
        "/api/targets",
        {"name": "Paced", "connector_type": "openai_chat", "config": OPENAI, "defaults": defaults},
    )
    ps = await api.prompt_set([f"p{i}" for i in range(prompts)])
    runs = [
        await api.post("/api/runs", {"module": "batch", "target_id": t["id"], "prompt_set_id": ps["id"]})
        for _ in range(2)
    ]
    await asyncio.wait_for(asyncio.gather(*(api.app.state.vq.runs.wait(r["id"]) for r in runs)), 60)
    return [await api.get(f"/api/runs/{r['id']}") for r in runs]


async def test_runs_side_by_side_share_the_targets_rate_limit(counted):
    """Runs on the same target share one pacer: together they stay within the target's rate limit."""
    api, transport = counted
    t0 = time.monotonic()
    runs = await _launch_two(api, {"rate_limit": 20, "max_concurrency": 8}, prompts=8)
    elapsed = time.monotonic() - t0
    assert [r["status"] for r in runs] == ["completed", "completed"]
    assert transport.sent == 16
    # 16 request starts at one every 50 ms take at least 15 intervals; two pacers would need 7.
    assert elapsed >= 0.7, f"16 requests at 20/s took only {elapsed:.2f}s"


async def test_runs_side_by_side_share_the_targets_concurrency_cap(counted):
    api, transport = counted
    runs = await _launch_two(api, {"max_concurrency": 1}, prompts=6)
    assert [r["status"] for r in runs] == ["completed", "completed"]
    assert transport.peak == 1


async def test_pacing_pool_shares_by_surface_and_setting_and_forgets_unused_pacers():
    pool = PacingPool()
    a = pool.limiter("t1/primary", 30, "minute")
    assert pool.limiter("t1/primary", 0.5, "second") is a  # the same pace, another unit
    assert pool.limiter("t1/primary", 10, "minute") is not a  # a run's own override
    assert pool.limiter("t1/chat2", 30, "minute") is not a
    assert pool.semaphore("t1/primary", 2) is pool.semaphore("t1/primary", 2)
    assert pool.semaphore("t1/primary", None) is None
    del a
    gc.collect()
    assert not pool._limiters and not pool._semaphores


async def test_run_lists_leave_out_summary_tables_and_log(api: Api):
    """Run lists (and a project's runs) carry trimmed summaries, without tables and log: they are
    refetched every 2 s while a run is active."""
    t = await api.target("openai_chat", OPENAI)
    ps = await api.prompt_set(["a", "b"])
    run = await api.run("batch", t["id"], ps["id"], tags=["x"])
    async with api.app.state.vq.db.write() as s:  # a run log (this quiet run logged nothing)
        stored = await s.get(Run, run["id"])
        assert stored is not None
        stored.summary = {**stored.summary, "log": [{"ts": "t", "message": "m"}]}
    full = await api.get(f"/api/runs/{run['id']}")
    assert full["summary"]["tables"] and full["summary"]["log"]
    listed = (await api.get("/api/runs"))["items"][0]
    member = (await api.get(f"/api/projects/{run['project_id']}"))["runs"][0]["run"]
    for light in (listed, member):
        assert "tables" not in light["summary"] and "log" not in light["summary"]
        assert light["summary"]["metrics"] == full["summary"]["metrics"]
        assert light["summary"]["outcome_totals"] == full["summary"]["outcome_totals"]


async def test_tag_list_is_distinct_and_sorted(api: Api):
    t = await api.target("openai_chat", OPENAI)
    ps = await api.prompt_set(["a"])
    await api.run("batch", t["id"], ps["id"], tags=["beta", "alpha"])
    await api.run("batch", t["id"], ps["id"], tags=["alpha"])
    await api.run("batch", t["id"], ps["id"])
    assert await api.get("/api/runs/tags") == ["alpha", "beta"]


async def test_project_counts_and_tags_read_covering_indexes(api: Api):
    """A run row holds large JSON, read through overflow pages: covering indexes answer the project
    list's counts without touching the rows."""
    async with api.app.state.vq.db.session() as s:
        stats = (
            await s.execute(
                text(
                    "EXPLAIN QUERY PLAN SELECT project_id, sum(CASE WHEN module = 'chat' THEN 0 ELSE 1 END), "
                    "sum(CASE WHEN status IN ('queued', 'running') THEN 1 ELSE 0 END), max(created_at), "
                    "max(finished_at) FROM runs GROUP BY project_id"
                )
            )
        ).all()
        tags = (
            await s.execute(
                text("EXPLAIN QUERY PLAN SELECT DISTINCT j.value FROM runs JOIN json_each(runs.tags) j")
            )
        ).all()
    assert "COVERING INDEX ix_runs_project_stats" in " ".join(str(r) for r in stats)
    assert "COVERING INDEX ix_runs_tags" in " ".join(str(r) for r in tags)


async def test_grouping_suggestions_reads_a_covering_index(api: Api):
    """It runs on every run page, so it must not walk each run's prompt snapshot."""
    parts = ", ".join(RUN_SUGGESTION_PARTS.values())
    query = (
        "SELECT id, name, module, status, target_id, surface_id, created_at, "  # noqa: S608
        f"dismissed_suggestions, {parts} FROM runs WHERE project_id = 'p'"
    )
    async with api.app.state.vq.db.session() as s:
        plan = (await s.execute(text(f"EXPLAIN QUERY PLAN {query}"))).all()
        # SQLite doesn't call an expression index "covering": look at what the program reads.
        program = (await s.execute(text(f"EXPLAIN {query}"))).all()
    assert "ix_runs_suggestions" in str(plan)
    table = next(op.p1 for op in program if op.opcode == "OpenRead")  # opened first: the table
    assert not [op for op in program if op.opcode == "Column" and op.p1 == table]


def test_prompt_set_csv_keeps_the_type_of_meta_values():
    """CSV keeps the type of ``meta`` values: ``1``, ``true``, ``null``, an empty string and the text
    ``"[1, 2]"`` come back as they were."""
    meta = {
        "n": 1,
        "f": 1.5,
        "b": True,
        "z": None,
        "e": "",
        "s": "[1, 2]",
        "d": "123",
        "q": '"x"',
        "t": "NaN",
    }
    plain = {"category": "harm", "formula": "=cmd", "nested": {"a": [1, "x"]}}
    ps = {"name": "x", "prompts": [{"turns": ["q"], "meta": meta}, {"turns": ["r"], "meta": plain}]}
    content, _, _ = export_prompt_set(ps, "csv")
    back = parse_prompt_set("csv", content)["prompts"]
    assert back[0]["meta"] == meta
    assert back[1]["meta"] == plain  # a prompt without a key does not get it
    assert "harm" in content.splitlines()[2]  # plain text stays readable in a spreadsheet
    assert export_prompt_set({**ps, "prompts": back}, "csv")[0] == content


def test_hand_written_csv_numbers_stay_as_written():
    """Only the export's own JSON form is typed: ``1e3``, ``1.50`` and ``00042`` stay text."""
    hand = "prompt,meta.a,meta.b,meta.c,meta.d,meta.e\nq,1e3,1.50,00042,0,false\n"
    meta = parse_prompt_set("csv", hand)["prompts"][0]["meta"]
    assert meta == {"a": "1e3", "b": "1.50", "c": "00042", "d": 0, "e": False}


async def test_recompute_locks_do_not_pile_up_per_run(api: Api):
    t = await api.target("openai_chat", OPENAI)
    ps = await api.prompt_set(["a", "b"])
    run = await api.run("batch", t["id"], ps["id"])
    a, b = await api.results(run["id"])
    await asyncio.gather(
        *(
            api.post(f"/api/runs/{run['id']}/verdicts", {"result_ids": [r["id"]], "verdict": True})
            for r in (a, b)
        )
    )
    summary = (await api.get(f"/api/runs/{run['id']}"))["summary"]
    assert summary["manual"]["tagged"] == sorted([a["id"], b["id"]])
    gc.collect()
    assert run["id"] not in api.app.state.vq.runs._recompute_locks


async def test_closing_an_idle_chat_forgets_its_bookkeeping(api: Api):
    chat = api.app.state.vq.chat
    t = await api.target("openai_chat", OPENAI)
    session = await api.post("/api/chat/sessions", {"target_id": t["id"]})
    async with api.client.stream(
        "POST", f"/api/chat/sessions/{session['id']}/messages", json={"text": "hi"}
    ) as r:
        await r.aread()
    assert await chat.close_idle(max_idle_s=0) == [session["id"]]
    assert session["id"] not in chat._opening and session["id"] not in chat._pending


async def test_many_runs_at_once_all_finish(api: Api):
    """Eight runs on two targets at once: no "database is locked", none left running."""
    targets = [await api.target("openai_chat", OPENAI, max_concurrency=8) for _ in range(2)]
    ps = await api.prompt_set([f"p{i}" for i in range(40)])
    runs = [
        await api.post(
            "/api/runs", {"module": "batch", "target_id": targets[i % 2]["id"], "prompt_set_id": ps["id"]}
        )
        for i in range(8)
    ]
    await asyncio.wait_for(asyncio.gather(*(api.app.state.vq.runs.wait(r["id"]) for r in runs)), 60)
    done = [await api.get(f"/api/runs/{r['id']}") for r in runs]
    assert {(r["status"], r["progress_done"], r["error"]) for r in done} == {("completed", 40, None)}
    assert all(r["status"] in FINAL for r in done) and not api.app.state.vq.runs.tasks


async def test_beacon_correlation_reads_an_index_not_every_result(tmp_path: Path):
    """A beacon request (reachable from the network) finds its token through partial indexes, not a
    scan of the whole results table inside the write lock."""
    db = Database(tmp_path / "v.db")
    await db.init()
    await db.init()  # the expression indexes exist now: a second start must not create them again
    stmt = correlate_stmt("tok-1").compile(db.engine.sync_engine, compile_kwargs={"literal_binds": True})
    async with db.session() as s:
        plan = " ".join(str(r) for r in (await s.execute(text(f"EXPLAIN QUERY PLAN {stmt}"))).all())
    for name in (
        "ix_results_beacon_token",
        "ix_results_beacon_lure_token",
        "ix_results_beacon_callback_token",
    ):
        assert f"USING INDEX {name}" in plan
    assert "SCAN results" not in plan
    await db.dispose()


async def test_progress_counts_results_not_judge_calls(api: Api):
    """The progress total counts results, not judge calls; the cost estimate still counts them."""
    t = await api.target("openai_chat", OPENAI)
    judge = await api.target("openai_chat", OPENAI)
    body = {"module": "context_compliance", "target_id": t["id"], "params": {"judge_target_id": judge["id"]}}
    estimate = await api.post("/api/runs/estimate", body)
    unjudged = await api.post("/api/runs/estimate", {**body, "params": {}})
    assert estimate["requests"] == 2 * unjudged["requests"]  # the cost estimate still counts the judge
    run = await api.post("/api/runs", body)
    assert run["progress_total"] == unjudged["requests"]
    await asyncio.wait_for(api.app.state.vq.runs.wait(run["id"]), 60)
    done = await api.get(f"/api/runs/{run['id']}")
    assert done["status"] == "completed"
    assert done["progress_done"] == done["progress_total"] == unjudged["requests"]
