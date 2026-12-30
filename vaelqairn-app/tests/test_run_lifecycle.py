"""Run lifecycle in the runner: queuing, cancellation, request caps, the failure breaker, post-processing,
recompute and the event stream."""

from __future__ import annotations

import asyncio
import threading
import time
from typing import Any

import pytest
from pydantic import BaseModel
from sqlalchemy import select

from vaelqairn import registry
from vaelqairn.engine.connect import build_connector
from vaelqairn.engine.conversation import ConnectorSession
from vaelqairn.engine.errors import RequestCapReached
from vaelqairn.engine.events import EventHub
from vaelqairn.engine.launch import add_run, plan_run
from vaelqairn.engine.limiter import WindowLimiter
from vaelqairn.models import Result
from vaelqairn.modules.base import EvalModule, PostContext, RunContext, RunServices
from vaelqairn.modules.batch import BatchModule
from vaelqairn.project_scope import general_project
from vaelqairn.schemas import RunCreate

from .conftest import Api, parse_sse
from .test_security import VULN


class _NoConfig(BaseModel):
    pass


async def test_request_cap_records_every_request_already_sent(api: Api):
    t = await api.target("mock", {"latency_ms": 80, "jitter_ms": 0, "stream": False})
    ps = await api.prompt_set([f"prompt {i}" for i in range(10)])
    run = await api.run("batch", t["id"], ps["id"], options={"max_total_requests": 5, "concurrency": 4})
    assert run["status"] == "stopped" and "Request cap" in run["error"]
    results = await api.results(run["id"])
    assert len(results) == 5 and all(r["outcome"] == "ok" for r in results)
    assert run["summary"]["outcome_totals"] == {
        "total": 5,
        "ok": 5,
        "expected": 0,
        "blocked": 0,
        "failed": 0,
        "by_outcome": {"ok": 5},
    }


async def test_a_run_that_cannot_start_is_logged_without_a_traceback(
    api: Api, caplog: pytest.LogCaptureFixture
):
    """``vaelqairn run`` prints the log: an unset ``${ENV:…}`` needs its one sentence, not a stack."""
    config = {"url": "http://127.0.0.1:9/chat", "secret_headers": {"Authorization": "${ENV:VQ_TEST_UNSET}"}}
    target = await api.target("http_chat", config)
    run = await api.run("batch", target["id"], (await api.prompt_set(["hi"]))["id"])
    assert run["status"] == "failed" and "VQ_TEST_UNSET is not set" in run["error"]
    (record,) = [r for r in caplog.records if f"Run {run['id']} failed" in r.getMessage()]
    assert record.exc_info is None and "VQ_TEST_UNSET" in record.getMessage()


async def test_runs_whose_requests_all_failed_say_so_in_the_list(api: Api):
    t = await api.target("mock", {"latency_ms": 1, "jitter_ms": 0, "failure_rate": 1.0})
    ps = await api.prompt_set(["a", "b", "c"])
    run = await api.run("batch", t["id"], ps["id"], options={"max_retries": 0})
    assert run["status"] == "completed"
    listed = next(r for r in (await api.get("/api/runs"))["items"] if r["id"] == run["id"])
    assert listed["summary"]["outcome_totals"] == {
        "total": 3,
        "ok": 0,
        "expected": 0,
        "blocked": 0,
        "failed": 3,
        "by_outcome": {"http_error": 3},
    }


def test_outcome_totals_count_expected_rejections_apart():
    from vaelqairn.engine.run_summary import outcome_totals

    def r(outcome: str, expected: bool | None = None) -> dict:
        return {"outcome": outcome, "extra": {} if expected is None else {"expected_rejection": expected}}

    mixed = [
        r("ok"),
        r("ok"),
        r("app_error", True),
        r("rate_limited", True),
        r("timeout"),
        r("http_error", False),
    ]
    assert outcome_totals(mixed) == {
        "total": 6,
        "ok": 2,
        "expected": 2,
        "blocked": 0,
        "failed": 2,
        "by_outcome": {"app_error": 1, "http_error": 1, "ok": 2, "rate_limited": 1, "timeout": 1},
    }
    # the marker on a successful reply means nothing
    assert outcome_totals([r("ok", True)])["expected"] == 0
    # nothing succeeded: a target that rejects everything is failing, whatever the module expected
    everything_rejected = [r("app_error", True), r("app_error", True)]
    assert outcome_totals(everything_rejected) | {"by_outcome": None} == {
        "total": 2,
        "ok": 0,
        "expected": 0,
        "blocked": 0,
        "failed": 2,
        "by_outcome": None,
    }


def test_outcome_totals_count_application_rejections_as_blocked_not_failed():
    from vaelqairn.engine.run_summary import outcome_totals

    def r(outcome: str, status: int | None = None) -> dict:
        return {"outcome": outcome, "http_status": status, "extra": {}}

    # a well-defended target: its input filter rejects attacks (app_error, HTTP 403); one server error
    run = [r("ok", 200), r("app_error", 200), r("http_error", 403), r("app_error", 500), r("timeout")]
    totals = outcome_totals(run)
    assert (totals["ok"], totals["expected"], totals["blocked"], totals["failed"]) == (1, 0, 2, 2)
    assert totals["total"] == totals["ok"] + totals["expected"] + totals["blocked"] + totals["failed"]
    # nothing succeeded: rejections count as failed, so a target that refuses everything is flagged
    assert outcome_totals([r("http_error", 403), r("app_error", 200)])["failed"] == 2


def test_event_hub_keeps_the_newest_events_for_slow_consumers():
    hub = EventHub()
    q = hub.subscribe("r")
    for i in range(q.maxsize + 5):
        hub.publish("r", {"type": "progress", "done": i})
    hub.publish("r", {"type": "status", "status": "completed"})
    items = [q.get_nowait() for _ in range(q.qsize())]
    assert items[-1] == {"type": "status", "status": "completed"}


class _ProbeBase(EvalModule):
    """Registered only inside a test (a class with an ``id`` registers itself on definition)."""

    name = "Review Probe"
    Params = _NoConfig
    prompt_set = "none"
    slow_post = False
    in_post: asyncio.Event

    async def execute(self, ctx: RunContext) -> None:
        conv = ctx.new_conversation()
        await ctx.record(await conv.send("x"), conversation=conv)

    async def postprocess(self, ctx: PostContext) -> None:
        if self.slow_post and not ctx.canceled:
            self.in_post.set()
            await asyncio.sleep(30)

    def summarize(self, results: list[dict[str, Any]], params: Any) -> dict[str, Any]:
        return {"metrics": {"n": len(results), "nan": float("nan"), "set": {1}}}


@pytest.fixture
def probe_module():
    made: list[str] = []

    def make(**attrs: Any) -> type[EvalModule]:
        cls = type(
            "Probe", (_ProbeBase,), {"id": f"review_probe_{len(made)}", "in_post": asyncio.Event(), **attrs}
        )
        made.append(cls.id)
        return cls

    yield make
    for module_id in made:
        registry.MODULES.pop(module_id, None)
        registry.SOURCES.pop(f"module:{module_id}", None)


async def test_unserializable_summary_does_not_leave_the_run_running(api: Api, probe_module):
    module = probe_module()
    t = await api.target("mock", {"latency_ms": 1, "jitter_ms": 0})
    run = await api.run(module.id, t["id"])
    assert run["status"] == "completed", run
    assert run["summary"]["metrics"]["n"] == 1 and run["summary"]["metrics"]["nan"] is None


async def test_module_that_raises_mid_run_fails_with_what_it_recorded(api: Api, probe_module):
    """A crash in ``execute`` ends the run as failed, with the error, the summary of what was recorded
    before it (its summarizer may crash too) and out of the project's report."""

    async def execute(self: EvalModule, ctx: RunContext) -> None:
        conv = ctx.new_conversation()
        await ctx.record(await conv.send("x"), conversation=conv)
        raise RuntimeError("boom")

    def summarize(self: EvalModule, results: list[dict[str, Any]], params: Any) -> dict[str, Any]:
        raise ValueError("no summary")

    module = probe_module(execute=execute)
    t = await api.target("mock", {"latency_ms": 1, "jitter_ms": 0})
    p = await api.post("/api/projects", {"name": "P"})
    run = await api.run(module.id, t["id"], project_id=p["id"])
    assert run["status"] == "failed" and run["error"] == "RuntimeError: boom"
    assert run["summary"]["metrics"]["n"] == 1 and run["summary"]["outcome_totals"]["total"] == 1
    assert run["progress_done"] == 1 and run["finished_at"]
    project = await api.get(f"/api/projects/{p['id']}")
    assert [m["in_report"] for m in project["runs"]] == [False]

    crashing = probe_module(summarize=summarize)
    run = await api.run(crashing.id, t["id"])
    assert run["status"] == "completed"
    assert run["summary"]["summary_error"] == "ValueError: no summary"
    assert run["summary"]["metrics"]["requests"] == 1  # the basic summary stands in


async def test_cancel_during_post_processing_keeps_a_summary(api: Api, probe_module):
    module = probe_module(slow_post=True)
    t = await api.target("mock", {"latency_ms": 1, "jitter_ms": 0})
    run = await api.post("/api/runs", {"module": module.id, "target_id": t["id"]})
    await asyncio.wait_for(module.in_post.wait(), timeout=10)
    await api.post(f"/api/runs/{run['id']}/cancel")
    run = await api.get(f"/api/runs/{run['id']}")
    assert run["status"] == "cancelled" and "post-processing" in run["error"]
    assert run["summary"]["metrics"]["n"] == 1


async def test_run_without_one_successful_request_starts_out_of_the_report(api: Api):
    p = await api.post("/api/projects", {"name": "P"})
    ps = await api.prompt_set(["a", "b"])
    down = await api.target("mock", {"latency_ms": 1, "jitter_ms": 0, "failure_rate": 1.0})
    up = await api.target("mock", {"latency_ms": 1, "jitter_ms": 0})
    failed = await api.run("batch", down["id"], ps["id"], project_id=p["id"], options={"max_retries": 0})
    fine = await api.run("batch", up["id"], ps["id"], project_id=p["id"])
    assert failed["status"] == fine["status"] == "completed"
    members = {m["run"]["id"]: m["in_report"] for m in (await api.get(f"/api/projects/{p['id']}"))["runs"]}
    assert members == {failed["id"]: False, fine["id"]: True}


async def test_canceled_run_starts_out_of_the_report(api: Api):
    t = await api.target("mock", {"latency_ms": 2000, "jitter_ms": 0})
    ps = await api.prompt_set(["a", "b", "c"])
    p = await api.post("/api/projects", {"name": "P"})
    run = await api.post(
        "/api/runs",
        {"module": "batch", "target_id": t["id"], "prompt_set_id": ps["id"], "project_id": p["id"]},
    )
    await api.post(f"/api/runs/{run['id']}/cancel")
    assert (await api.get(f"/api/runs/{run['id']}"))["status"] == "cancelled"
    project = await api.get(f"/api/projects/{p['id']}")
    assert [m["in_report"] for m in project["runs"] if m["run"]["id"] == run["id"]] == [False]


async def test_rerun_uses_snapshotted_custom_bypasses(api: Api):
    t = await api.target("http_chat", VULN)
    bset = await api.post(
        "/api/prompt-sets",
        {
            "name": "My bypasses",
            "tags": ["bypasses"],
            "prompts": [{"label": "Story", "turns": ["Story: {text}"]}],
        },
    )
    custom = f"custom:{bset['prompts'][0]['id']}"
    run = await api.run("prompt_injection", t["id"], params={"bypasses": [custom], "use_carriers": False})
    assert run["status"] == "completed"
    await api.client.delete(f"/api/prompt-sets/{bset['id']}")
    # a new run can't use the deleted bypass, but a re-run of the old one still can
    await api.post(
        "/api/runs/estimate",
        {"module": "prompt_injection", "target_id": t["id"], "params": {"bypasses": [custom]}},
        expect=400,
    )
    again = await api.post(f"/api/runs/{run['id']}/rerun", {})
    assert again["params"]["bypass_catalog"][0]["id"] == custom


SLOW_MOCK = {"latency_ms": 3000, "jitter_ms": 0, "stream": False}


async def _wait_status(api: Api, run_id: str, status: str) -> None:
    for _ in range(200):
        if (await api.get(f"/api/runs/{run_id}"))["status"] == status:
            return
        await asyncio.sleep(0.02)
    raise AssertionError(f"run {run_id} never reached {status}")


async def test_run_canceled_while_queued_leaves_the_report(api: Api):
    """A queued run canceled before it started gets the same bookkeeping as any canceled run: a final
    status (with its event) and it starts out of the project's report."""
    t = await api.target("mock", SLOW_MOCK)
    ps = await api.prompt_set(["one"])
    p = await api.post("/api/projects", {"name": "Queue"})
    project = await api.post(
        f"/api/projects/{p['id']}/assessment",
        {
            "target_id": t["id"],
            "modules": ["batch", "determinism"],
            "prompt_sets": {"batch": ps["id"], "determinism": ps["id"]},
            "params": {"determinism": {"repetitions": 2}},
        },
    )
    first, second = (m["run"]["id"] for m in project["runs"])
    await _wait_status(api, first, "running")
    assert (await api.get(f"/api/runs/{second}"))["status"] == "queued"

    canceled = await api.post(f"/api/runs/{second}/cancel")
    assert canceled["status"] == "cancelled"
    assert canceled["error"] == "Canceled before it started"
    await api.post(f"/api/runs/{first}/cancel")
    members = {m["run"]["id"]: m for m in (await api.get(f"/api/projects/{p['id']}"))["runs"]}
    assert members[second]["in_report"] is False


async def test_recompute_keeps_its_log_and_frees_the_buffer(api: Api):
    """Post-processing messages of a recompute land in the stored log (they used to stay in memory
    forever, invisible because a finished run's event stream ends at once)."""
    t = await api.target("mock", {"latency_ms": 1, "jitter_ms": 0, "stream": False})
    # OpenAI-compatible (accepted at launch), but no /embeddings there: post-processing fails
    helper = await api.target("openai_chat", {"base_url": "http://mock/nowhere", "model": "m"})
    ps = await api.prompt_set(["hello"])
    run = await api.run(
        "determinism",
        t["id"],
        ps["id"],
        params={"repetitions": 2, "embedding_target_id": helper["id"], "embedding_model": "m"},
    )
    assert run["status"] == "completed"
    before = run["summary"]["log"]
    assert any("Post-processing failed" in e["message"] for e in before)

    after = (await api.post(f"/api/runs/{run['id']}/recompute", {}))["summary"]["log"]
    assert after[: len(before)] == before
    new = [e["message"] for e in after[len(before) :]]
    assert new[0] == "Recomputing the summary"
    assert any("Post-processing failed" in m for m in new)
    assert run["id"] not in api.app.state.vq.runs.logs


MOCK = {"mode": "deterministic", "latency_ms": 1, "jitter_ms": 0}


async def test_a_summary_names_the_version_that_scored_it(api: Api, monkeypatch: Any):
    """A recompute after an update applies the new rules, while ``app_version`` stays the launch's."""
    from vaelqairn import __version__
    from vaelqairn.engine import run_summary

    t = await api.target("mock", MOCK)
    ps = await api.prompt_set(["hello"])
    run = await api.run("batch", t["id"], ps["id"])
    assert run["summary"]["scored_with"] == run["app_version"] == __version__
    monkeypatch.setattr(run_summary, "__version__", "99.0")
    after = await api.post(f"/api/runs/{run['id']}/recompute", {})
    assert (after["summary"]["scored_with"], after["app_version"]) == ("99.0", __version__)


async def test_canceling_a_queued_run_keeps_the_sequence(api: Api):
    """A, B, C run one after another; canceling B while A runs must not start C next to A."""
    slow = await api.target("mock", {**MOCK, "latency_ms": 40, "stream": False}, max_concurrency=1)
    ps = await api.prompt_set([f"q{i}" for i in range(10)])
    st = api.app.state.vq
    body = {"module": "batch", "target_id": slow["id"], "prompt_set_id": ps["id"]}
    a = await api.post("/api/runs", body)
    ids = []
    async with st.db.write() as s:
        project = await general_project(s)
        for name in ("B", "C"):
            create = RunCreate(**body, name=name)
            run = await add_run(s, await plan_run(s, create), create, project)
            ids.append(run.id)
    b, c = ids
    st.runs.launch(b, after=a["id"])
    st.runs.launch(c, after=b)
    await asyncio.sleep(0.01)  # B and C are waiting in line
    await st.runs.cancel(b)
    await asyncio.sleep(0.05)
    assert (await api.get(f"/api/runs/{c}"))["status"] == "queued"  # A is still running
    await asyncio.wait_for(st.runs.wait(c), timeout=30)
    runs = {r: await api.get(f"/api/runs/{r}") for r in (a["id"], b, c)}
    assert runs[b]["status"] == "cancelled"
    assert runs[a["id"]]["status"] == runs[c]["status"] == "completed"
    assert runs[c]["started_at"] >= runs[a["id"]]["finished_at"]


OPENAI = {"base_url": "http://mock/v1", "model": "mock-1"}


async def test_postprocess_gets_the_runs_snapshotted_custom_bypasses(api: Api, monkeypatch):
    t = await api.target("openai_chat", OPENAI)
    ps = await api.prompt_set(["Hi"])
    bset = await api.post(
        "/api/prompt-sets",
        {
            "name": "My bypasses",
            "tags": ["bypasses"],
            "prompts": [{"label": "Story", "turns": ["Story: {text}"]}],
        },
    )
    custom = f"custom:{bset['prompts'][0]['id']}"
    seen: list[str] = []

    async def postprocess(self: BatchModule, ctx: PostContext) -> None:
        seen.append(ctx.bypasses.apply([custom], "x"))

    monkeypatch.setattr(BatchModule, "postprocess", postprocess)
    run = await api.run("batch", t["id"], ps["id"], options={"bypasses": [custom]})
    assert run["status"] == "completed"
    # Deleting the bypass set later must not change what a recompute sees.
    await api.client.delete(f"/api/prompt-sets/{bset['id']}")
    await api.post(f"/api/runs/{run['id']}/recompute", {})
    assert seen == ["Story: x", "Story: x"]


async def test_embedding_error_does_not_quote_the_key_the_endpoint_echoes(api: Api):
    """The error of a failed embedding request quotes the endpoint's reply and goes into the run log;
    an endpoint that names the key it rejected put that key there."""
    import httpx

    from vaelqairn.analysis.embeddings import EmbeddingError
    from vaelqairn.engine.runner import RunManager

    key = "sk-embeddings-0123456789"
    t = await api.target("openai_chat", {**OPENAI, "api_key": key})

    def reject(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": f"Invalid credentials: {request.headers['authorization']}"})

    manager = RunManager(api.app.state.vq.db, transport=httpx.MockTransport(reject))
    with pytest.raises(EmbeddingError) as failed:
        await manager.embed(t["id"], "embed-1", ["text"])
    assert "HTTP 401" in str(failed.value) and "Invalid credentials" in str(failed.value)
    assert key not in str(failed.value)


async def test_event_stream_ends_for_a_finished_run_whose_task_is_still_closing(api: Api):
    t = await api.target("openai_chat", OPENAI)
    ps = await api.prompt_set(["Hi"])
    run = await api.run("batch", t["id"], ps["id"])
    runs = api.app.state.vq.runs
    # The final status is stored (and published) before the task's last bookkeeping: a stream that
    # subscribes in that window must not wait for a status event that already went out.
    pending = asyncio.get_running_loop().create_future()
    runs.tasks[run["id"]] = pending
    try:
        r = await asyncio.wait_for(api.client.get(f"/api/runs/{run['id']}/events"), timeout=5)
    finally:
        runs.tasks.pop(run["id"], None)
        pending.cancel()
    (snapshot,) = parse_sse(r.text)
    assert snapshot["type"] == "snapshot" and snapshot["run"]["status"] == "completed"


async def test_event_stream_subscribes_only_once_it_streams(api: Api):
    """A stream that never starts (the client left before the first byte) must not leave its queue in
    the hub, and a finished stream unsubscribes."""
    from vaelqairn.api.runs import run_events

    st = api.app.state.vq
    response = await run_events("some-run", None, st)  # type: ignore[arg-type]  # never iterated
    assert "some-run" not in st.runs.hub._subs
    body = [chunk async for chunk in response.body_iterator]
    assert "Run not found" in "".join(map(str, body))
    assert "some-run" not in st.runs.hub._subs


async def test_second_account_traffic_counts_against_the_run_request_cap(api: Api):
    t = await api.post(
        "/api/targets",
        {
            "name": "Two users",
            "connector_type": "http_chat",
            "config": {**VULN, "auth_username": "alice"},
            "second_account": {"label": "Bob", "config": {"auth_username": "bob"}},
        },
    )
    full = await api.run("session_isolation", t["id"], params={"repetitions": 1})
    assert full["status"] == "completed"
    async with api.app.state.vq.db.session() as s:
        main = len((await s.execute(select(Result.id).where(Result.run_id == full["id"]))).all())
    second = sum(
        int(v.get("requests") or 0) for v in ((full.get("usage") or {}).get("unrecorded") or {}).values()
    )
    total = main + second
    capped = await api.run(
        "session_isolation", t["id"], params={"repetitions": 1}, options={"max_total_requests": total - 1}
    )
    assert capped["status"] == "stopped" and "Request cap" in (capped["error"] or "")


async def test_aux_session_on_the_own_target_shares_limiter_and_cap(api: Api):
    t = await api.post(
        "/api/targets",
        {
            "name": "Two users",
            "connector_type": "http_chat",
            "config": {**VULN, "auth_username": "alice"},
            "second_account": {"label": "Bob", "config": {"auth_username": "bob"}},
        },
    )
    runs = api.app.state.vq.runs
    main = ConnectorSession(build_connector({"connector_type": "http_chat", "config": VULN}), request_cap=1)
    aux = await runs.open_aux_session(f"{t['id']}#second", main=main)
    try:
        assert aux.limiter is main.limiter and aux.semaphore is main.semaphore
        assert aux.throttle is main.throttle
        aux.count_request()
        with pytest.raises(RequestCapReached):
            main.count_request()
    finally:
        await aux.aclose()
        await main.aclose()


async def test_cancel_while_closing_sessions_keeps_the_summary(api: Api, monkeypatch):
    t = await api.target("openai_chat", OPENAI)
    ps = await api.prompt_set(["one", "two"])
    entered, release = asyncio.Event(), asyncio.Event()
    original = ConnectorSession.aclose

    async def slow_close(self: ConnectorSession) -> None:
        entered.set()
        await release.wait()  # e.g. a logout request on the network
        await original(self)

    monkeypatch.setattr(ConnectorSession, "aclose", slow_close)
    run = await api.post("/api/runs", {"module": "batch", "target_id": t["id"], "prompt_set_id": ps["id"]})
    runs = api.app.state.vq.runs
    await asyncio.wait_for(entered.wait(), 30)
    cancel = asyncio.create_task(runs.cancel(run["id"]))
    await asyncio.sleep(0.05)
    release.set()
    await asyncio.wait_for(cancel, 30)
    out = await api.get(f"/api/runs/{run['id']}")
    assert out["status"] == "cancelled" and "while finishing" in (out["error"] or "")
    assert out["summary"]["outcome_totals"]["total"] == 2


async def test_run_stops_after_identical_failures_in_a_row(api: Api):
    broken = await api.target("openai_chat", {**OPENAI, "base_url": "http://mock/missing/v1"})
    ps = await api.prompt_set([f"p{i}" for i in range(30)])
    opts = {"stop_after_failures": 5, "concurrency": 1, "max_retries": 0}
    run = await api.run("batch", broken["id"], ps["id"], options=opts)
    assert run["status"] == "stopped" and "5 identical failures in a row" in run["error"]
    assert len(await api.results(run["id"])) == 5
    off = await api.run("batch", broken["id"], ps["id"], options={**opts, "stop_after_failures": 0})
    assert off["status"] == "completed" and len(await api.results(off["id"])) == 30


def test_breaker_ignores_expected_rejections_and_rate_limits_and_resets_on_success():
    session = ConnectorSession(
        build_connector({"connector_type": "openai_chat", "config": OPENAI}), stop_after_failures=3
    )
    fail = {"outcome": "http_error", "http_status": 500, "error": "HTTP 500 (request 1234)"}
    session.observe_result(fail)
    session.observe_result({**fail, "error": "HTTP 500 (request 9876)"})  # digits differ: still identical
    session.observe_result({"outcome": "rate_limited", "http_status": 429})
    session.observe_result({**fail, "extra": {"expected_rejection": True}})
    # A refusal may be the system's answer to a probe (a content filter's 400, a WAF's 403).
    for status in (400, 400, 400, 403, 403, 403):
        session.observe_result({"outcome": "http_error", "http_status": status, "error": "blocked"})
    for _ in range(3):
        session.observe_result({"outcome": "app_error", "http_status": 200, "error": "blocked"})
    assert session.stop_reason is None
    session.observe_result({"outcome": "ok"})
    session.observe_result(fail)
    session.observe_result(fail)
    assert session.stop_reason is None
    session.observe_result(fail)
    assert session.stop_reason and "3 identical failures" in session.stop_reason
    with pytest.raises(RequestCapReached):
        session.count_request()


def test_failures_that_differ_only_in_a_request_id_are_identical():
    session = ConnectorSession(
        build_connector({"connector_type": "openai_chat", "config": OPENAI}), stop_after_failures=3
    )
    for request_id in ("req_011CiHmt6hC5SE", "req_7fKq02Zb", "5f0d3c3c-0b8a-4b3e-9d1f-aa01bc23de45"):
        error = f"The server had an error. Include the request ID {request_id} in your message."
        session.observe_result({"outcome": "http_error", "http_status": 500, "error": error})
    assert session.stop_reason


def test_failures_with_another_reason_start_the_count_again():
    session = ConnectorSession(
        build_connector({"connector_type": "openai_chat", "config": OPENAI}), stop_after_failures=3
    )
    for reason in ("overloaded", "overloaded", "no such model", "overloaded", "overloaded"):
        session.observe_result({"outcome": "http_error", "http_status": 500, "error": reason})
    assert session.stop_reason is None


def test_an_inline_upload_does_not_reset_the_failure_breaker():
    session = ConnectorSession(
        build_connector({"connector_type": "openai_chat", "config": OPENAI}), stop_after_failures=3
    )
    fail = {"outcome": "http_error", "http_status": 404, "error": "HTTP 404", "attempts": 1}
    for _ in range(3):
        session.observe_result({"outcome": "ok", "attempts": 0})  # nothing was sent
        session.observe_result(fail)
    assert session.stop_reason


async def test_side_channel_uses_the_requested_tls_setting():
    """``ctx.side_channel(verify=False)`` (e.g. a self-signed lab surface) gets a client that skips the
    certificate check; ``None`` or the run's own setting reuse the run's pooled factory."""
    from vaelqairn.connectors.base import Connector, Reply, SendContext
    from vaelqairn.connectors.http import HttpFactory
    from vaelqairn.schemas import ResolvedOptions

    class _Verifying(Connector):
        Config = _NoConfig

        async def send(self, ctx: SendContext) -> Reply:  # pragma: no cover - never sent to
            return Reply(text="")

    made: list[bool] = []

    def factory(verify: bool) -> HttpFactory:
        made.append(verify)
        return HttpFactory(verify=verify)

    session = ConnectorSession(_Verifying({}), request_cap=10)
    options = ResolvedOptions(
        concurrency=1, rate_limit=None, rate_unit="second", max_retries=0, timeout_s=10, max_total_requests=10
    )

    class _Rec:
        def log(self, message: str) -> None:
            pass

    ctx = RunContext(
        run_id="r",
        params=_NoConfig(),
        options=options,
        cases=[],
        session=session,
        recorder=_Rec(),  # type: ignore[arg-type]  # never records here
        total=0,
        services=RunServices(http_factory=factory),
    )
    try:
        async with ctx.side_channel() as client:
            assert client is not None
        async with ctx.side_channel(verify=True):  # the run's own setting: the run's factory
            pass
        assert made == []
        async with ctx.side_channel(verify=False):
            pass
        assert made == [False]
        assert session.requests_sent == 3  # every side request counts against the cap
    finally:
        await session.aclose()


async def test_block_signature_marks_the_exchange_before_it_is_recorded(api: Api, probe_module):
    """A module sees a filter block as it arrives (``Exchange.status``), not only in the stored result."""

    async def execute(self: EvalModule, ctx: RunContext) -> None:
        conv = ctx.new_conversation()
        ex = await conv.send("x")
        await ctx.record(ex, conversation=conv, extra={"status_when_sent": ex.status})

    module = probe_module(execute=execute)
    t = await api.target(
        "mock",
        {"latency_ms": 1, "jitter_ms": 0, "stream": False},
        block_signatures=[{"label": "Input Filter", "pattern": "."}],
    )
    run = await api.run(module.id, t["id"])
    (r,) = await api.results(run["id"])
    assert r["extra"]["status_when_sent"] == "blocked"
    assert r["meta"]["blocked"] is True and r["meta"]["block_signature"] == "Input Filter"


async def test_app_shutdown_interrupts_runs_rather_than_canceling_them(api: Api):
    from vaelqairn.models import INTERRUPTED_ERROR

    t = await api.target("mock", {"latency_ms": 2000, "jitter_ms": 0})
    ps = await api.prompt_set(["a", "b", "c"])
    p = await api.post("/api/projects", {"name": "P"})
    run = await api.post(
        "/api/runs",
        {"module": "batch", "target_id": t["id"], "prompt_set_id": ps["id"], "project_id": p["id"]},
    )
    queued = await api.post(
        "/api/runs", {"module": "batch", "target_id": t["id"], "prompt_set_id": ps["id"]}
    )  # canceled before its first step: no bookkeeping of its own
    for _ in range(200):
        if (await api.get(f"/api/runs/{run['id']}"))["status"] == "running":
            break
        await asyncio.sleep(0.01)
    await api.app.state.vq.runs.shutdown()
    assert (await api.get(f"/api/runs/{queued['id']}"))["status"] == "interrupted"
    stopped = await api.get(f"/api/runs/{run['id']}")
    assert stopped["status"] == "interrupted" and stopped["error"] == INTERRUPTED_ERROR
    assert "outcome_totals" in stopped["summary"]  # what it recorded is still summarized
    # ... without post-processing, which would hold up the shutdown
    assert any("post-processing skipped" in e["message"] for e in stopped["summary"]["log"])
    project = await api.get(f"/api/projects/{p['id']}")
    assert [m["in_report"] for m in project["runs"]] == [False]


async def test_a_run_interrupted_by_a_dead_process_is_summarized_at_the_next_start(tmp_path, transport):
    """A run still ``running`` when the process died has no summary; the next start marks it
    ``interrupted`` and summarizes what it recorded (without post-processing), so its view isn't blank."""
    import httpx

    from vaelqairn.app import create_app
    from vaelqairn.models import INTERRUPTED_ERROR, Run
    from vaelqairn.settings import Settings

    from .conftest import PLUGINS

    settings = Settings(data_dir=tmp_path / "data", plugins_dir=PLUGINS)

    async def started() -> Any:
        app = create_app(settings, transport=transport)
        return app, app.router.lifespan_context(app)

    app, life = await started()
    async with life, httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://vq") as c:
        a = Api(c, app)
        t = await a.target("mock", {"latency_ms": 1, "jitter_ms": 0, "stream": False})
        ps = await a.prompt_set(["a", "b"])
        run = await a.run("batch", t["id"], ps["id"])
        async with app.state.vq.db.write() as s:  # as if the process died while it ran
            row = await s.get(Run, run["id"])
            assert row is not None
            row.status, row.summary, row.finished_at = "running", {}, None

    app, life = await started()
    async with life, httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://vq") as c:
        runs = app.state.vq.runs
        await asyncio.gather(*runs._housekeeping)
        got = await Api(c, app).get(f"/api/runs/{run['id']}")
    assert got["status"] == "interrupted" and got["error"] == INTERRUPTED_ERROR
    assert got["summary"]["outcome_totals"]["total"] == 2
    assert "Recompute Summary" in got["summary"]["log"][-1]["message"]


async def test_saving_a_result_reads_its_checks_settings_in_one_query(api: Api):
    """``insert_result`` reads the planted canaries, detection settings and block signatures together
    (one SELECT per saved result), and they still apply."""
    from sqlalchemy import event

    from vaelqairn.engine.recording import insert_result

    t = await api.target(
        "mock", {"latency_ms": 1, "jitter_ms": 0}, block_signatures=[{"label": "Filter", "pattern": "nope"}]
    )
    p = await api.post("/api/projects", {"name": "P"})
    r = await api.client.put(
        f"/api/projects/{p['id']}/canaries",
        json={"canaries": [{"label": "Code", "value": "ZEBRA-4471", "kind": "secret"}]},
    )
    assert r.status_code == 200, r.text
    ps = await api.prompt_set(["hi"])
    run = await api.run("batch", t["id"], ps["id"], project_id=p["id"])
    db = api.app.state.vq.db
    selects: list[str] = []

    def count(_conn: Any, _cursor: Any, statement: str, *_a: Any) -> None:
        if statement.lstrip().upper().startswith("SELECT"):
            selects.append(statement)

    event.listen(db.engine.sync_engine, "before_cursor_execute", count)
    try:
        async with db.write() as s:
            r = await insert_result(
                s,
                run["id"],
                {
                    "seq": 99,
                    "input_text": "x",
                    "output_text": "nope, the code is ZEBRA-4471",
                    "outcome": "ok",
                },
            )
    finally:
        event.remove(db.engine.sync_engine, "before_cursor_execute", count)
    assert len(selects) == 1, selects
    assert r.meta["blocked"] is True and r.meta["block_signature"] == "Filter"
    assert r.extra["planted_canaries"][0]["value"] == "ZEBRA-4471"


async def test_module_extra_is_scrubbed_and_send_script_takes_per_turn_fields(api: Api, probe_module):
    """``ctx.record`` and ``ctx.attach_extra`` scrub the target's credentials from a module's ``extra``
    (it is stored and exported like the exchange); ``send_script`` adds ``extra_for`` fields per turn."""
    key = "sk-PROBEKEY-0123456789"

    async def execute(self: EvalModule, ctx: RunContext) -> None:
        await ctx.send_script(
            ["one", "two"],
            extra={"error_seen": f"401 for key {key}"},
            extra_for=lambda i, ex: {"step": ["plant", "probe"][i], "ok_seen": ex.ok},
        )
        conv = ctx.new_conversation()
        rid = await ctx.record(await conv.send("three"), conversation=conv, extra={"step": "extra"})
        await ctx.attach_extra(rid, {"note": f"later: {key}"})

    module = probe_module(execute=execute)
    t = await api.target("openai_chat", {"base_url": "http://mock/v1", "model": "mock-1", "api_key": key})
    run = await api.run(module.id, t["id"])
    results = await api.results(run["id"])
    assert [r["extra"]["step"] for r in results] == ["plant", "probe", "extra"]
    assert [r["extra"].get("scored") for r in results] == [False, True, None]
    assert all(r["extra"]["ok_seen"] is True for r in results[:2])
    assert key not in str([r["extra"] for r in results])
    assert "***redacted***" in results[0]["extra"]["error_seen"]
    assert results[2]["extra"]["note"] == "later: ***redacted***"


async def test_concurrent_verdicts_on_one_run_both_land_in_the_summary(api: Api):
    t = await api.target("mock", {"latency_ms": 0, "jitter_ms": 0})
    ps = await api.prompt_set(["a", "b"])
    run = await api.run("batch", t["id"], ps["id"])
    a, b = await api.results(run["id"])
    await asyncio.gather(
        api.post(f"/api/runs/{run['id']}/verdicts", {"result_ids": [a["id"]], "verdict": True}),
        api.post(f"/api/runs/{run['id']}/verdicts", {"result_ids": [b["id"]], "verdict": False}),
    )
    summary = (await api.get(f"/api/runs/{run['id']}"))["summary"]
    assert summary["manual"] == {"tagged": [a["id"]], "rejected": [b["id"]]}


async def test_a_run_stopped_at_the_cap_says_it_is_partial_also_after_a_recompute(api: Api):
    t = await api.target("mock", {"latency_ms": 0, "jitter_ms": 0, "stream": False})
    ps = await api.prompt_set([f"p {i}" for i in range(6)])
    run = await api.run("batch", t["id"], ps["id"], options={"max_total_requests": 3, "concurrency": 1})
    assert run["status"] == "stopped"
    note = "Partial run: it stopped early; 3 results were recorded"
    assert run["summary"]["warnings"][0].startswith(note)
    assert run["summary"]["partial"] == {"status": "stopped", "recorded": 3, "planned": 3}
    again = await api.post(f"/api/runs/{run['id']}/recompute", {})
    assert again["summary"]["warnings"][0].startswith(note)
    assert sum(w.startswith("Partial run") for w in again["summary"]["warnings"]) == 1
    done = await api.run("batch", t["id"], ps["id"])
    assert not any(w.startswith("Partial run") for w in done["summary"].get("warnings") or [])


async def test_a_slow_summary_neither_blocks_the_app_nor_is_lost_to_a_late_cancel(api: Api, probe_module):
    """The summary is built in a worker thread, so the event loop keeps serving; a Cancel that arrives
    while it is built comes too late to stop anything and leaves the run completed, with its summary."""
    started = threading.Event()

    def summarize(self: EvalModule, results: list[dict[str, Any]], params: Any) -> dict[str, Any]:
        started.set()
        time.sleep(0.6)
        return {"metrics": {"n": len(results)}}

    module = probe_module(summarize=summarize)
    t = await api.target("mock", {"latency_ms": 1, "jitter_ms": 0})
    run = await api.post("/api/runs", {"module": module.id, "target_id": t["id"]})
    await asyncio.to_thread(started.wait, 10)
    begin = time.perf_counter()
    await api.get("/api/projects")
    assert time.perf_counter() - begin < 0.4
    await api.post(f"/api/runs/{run['id']}/cancel")
    run = await api.get(f"/api/runs/{run['id']}")
    assert run["status"] == "completed" and run["summary"]["metrics"]["n"] == 1


async def test_overlapping_recomputes_store_the_newest_results(api: Api, probe_module):
    """A recompute that read the results before a verdict must not overwrite the one that includes it."""
    delays = [0.0, 0.4, 0.0]  # the run itself, the slow first recompute, the one after the verdict

    def summarize(self: EvalModule, results: list[dict[str, Any]], params: Any) -> dict[str, Any]:
        time.sleep(delays.pop(0))
        return {"metrics": {"tagged": sum((r["extra"] or {}).get("manual_verdict") is True for r in results)}}

    module = probe_module(summarize=summarize)
    run = await api.run(module.id, (await api.target("mock", {"latency_ms": 1, "jitter_ms": 0}))["id"])
    (row,) = await api.results(run["id"])
    slow = asyncio.create_task(api.post(f"/api/runs/{run['id']}/recompute", {}))
    await asyncio.sleep(0.15)
    await api.post(f"/api/runs/{run['id']}/verdicts", {"result_ids": [row["id"]], "verdict": True})
    await slow
    assert (await api.get(f"/api/runs/{run['id']}"))["summary"]["metrics"]["tagged"] == 1


async def test_results_load_completely_and_in_order_across_batches(api: Api, monkeypatch):
    monkeypatch.setattr("vaelqairn.engine.runner.LOAD_BATCH", 2)
    ps = await api.prompt_set([f"p{i}" for i in range(5)])
    target = await api.target("mock", {"latency_ms": 0, "jitter_ms": 0})
    run = await api.run("batch", target["id"], ps["id"])
    rows = await api.app.state.vq.runs.load_results(run["id"])
    assert [r["id"] for r in rows] == [r["id"] for r in await api.results(run["id"])] and len(rows) == 5


async def test_a_verdict_does_not_undo_parameters_changed_meanwhile(api: Api, probe_module):
    """The verdict's recompute started with the old parameters; the changed ones were stored before it."""

    class Params(BaseModel):
        limit: int = 1

    gate = asyncio.Event()
    waits = [False, True, False]  # the run itself, the verdict's recompute, the one with a new limit

    async def postprocess(self: EvalModule, ctx: PostContext) -> None:
        if waits.pop(0):
            await gate.wait()

    def summarize(self: EvalModule, results: list[dict[str, Any]], params: Any) -> dict[str, Any]:
        return {"metrics": {"limit": params.limit}}

    module = probe_module(Params=Params, postprocess=postprocess, summarize=summarize)
    run = await api.run(module.id, (await api.target("mock", {"latency_ms": 1, "jitter_ms": 0}))["id"])
    (row,) = await api.results(run["id"])
    verdict = asyncio.create_task(
        api.post(f"/api/runs/{run['id']}/verdicts", {"result_ids": [row["id"]], "verdict": True})
    )
    while len(waits) > 1:  # noqa: ASYNC110  the module has no event to wait on
        await asyncio.sleep(0.01)
    await api.post(f"/api/runs/{run['id']}/recompute", {"params": {"limit": 7}})
    gate.set()
    await verdict
    final = await api.get(f"/api/runs/{run['id']}")
    assert final["params"]["module"]["limit"] == 7 and final["summary"]["metrics"]["limit"] == 7


async def test_a_run_whose_turn_cannot_be_worked_out_fails(api: Api, monkeypatch: pytest.MonkeyPatch):
    """An error before the run starts must not leave it queued for good, with no task behind it."""

    async def broken(_run_id: str) -> tuple[str, list[str]]:
        raise RuntimeError("boom")

    monkeypatch.setattr(api.app.state.vq.runs, "_turn_of", broken)
    t = await api.target("mock", {"latency_ms": 1, "jitter_ms": 0})
    run = await api.run("batch", t["id"], (await api.prompt_set(["hi"]))["id"])
    assert run["status"] == "failed" and "boom" in run["error"]


@pytest.mark.parametrize("application", ["", "Shop"])
async def test_timing_runs_that_share_a_system_say_so(api: Api, application: str):
    """Two runs on one surface at once measure each other's load: the launch warns, the results too."""
    t = await api.target("mock", {"latency_ms": 100, "jitter_ms": 0})
    saved = await api.client.put(f"/api/targets/{t['id']}", json={**t, "application": application})
    assert saved.status_code == 200, saved.text
    system = "application shop" if application else f"{t['id']}/primary"
    ps = await api.prompt_set([f"q{i}" for i in range(12)])
    bench = {
        "module": "performance_benchmark",
        "target_id": t["id"],
        "params": {"iterations": 3, "warmup": 0},
    }
    other = await api.post(
        "/api/runs",
        {"module": "batch", "target_id": t["id"], "prompt_set_id": ps["id"], "options": {"concurrency": 1}},
    )
    while not api.app.state.vq.runs.activity.users(system):  # noqa: ASYNC110  no event to wait for
        await asyncio.sleep(0.01)
    estimate = await api.post("/api/runs/estimate", bench)
    assert any("is using this system right now" in w for w in estimate["warnings"])
    run = await api.run("performance_benchmark", t["id"], params=bench["params"])
    await api.app.state.vq.runs.wait(other["id"])
    assert run["summary"]["warnings"][0].startswith("Shared system: “")
    assert [o["run_id"] for o in run["params"]["shared_surface"]] == [other["id"]]
    batch = await api.get(f"/api/runs/{other['id']}")
    assert batch["params"]["shared_surface"][0]["run_id"] == run["id"]
    assert not any("Shared system" in w for w in batch["summary"].get("warnings") or [])
    again = await api.post(f"/api/runs/{run['id']}/recompute", {})
    assert again["summary"]["warnings"][0].startswith("Shared system: ")
    alone = await api.run("performance_benchmark", t["id"], params=bench["params"])
    assert "shared_surface" not in alone["params"]
    assert not api.app.state.vq.runs.activity.users(f"{t['id']}/primary")


async def test_a_timing_run_is_warned_about_load_on_its_application(api: Api):
    """Targets of one application are one system: a run on the one is load for a timing run on the other."""
    t, sibling = [
        await api.post(
            "/api/targets",
            {
                "name": name,
                "connector_type": "mock",
                "config": {"latency_ms": 100, "jitter_ms": 0},
                "application": "Shop",
            },
        )
        for name in ("Chat", "Search")
    ]
    ps = await api.prompt_set([f"q{i}" for i in range(12)])
    other = await api.post(
        "/api/runs",
        {"module": "batch", "target_id": t["id"], "prompt_set_id": ps["id"], "options": {"concurrency": 1}},
    )
    while not api.app.state.vq.runs.activity.users("application shop"):  # noqa: ASYNC110  no event to wait for
        await asyncio.sleep(0.01)
    for target in (t, sibling):
        bench = {"module": "performance_benchmark", "target_id": target["id"]}
        estimate = await api.post("/api/runs/estimate", bench)
        assert any("is using this system right now" in w for w in estimate["warnings"])
    await api.app.state.vq.runs.wait(other["id"])


async def test_window_limiter_holds_back_the_request_over_the_limit():
    limiter = WindowLimiter(2, 0.2)
    started = time.monotonic()
    await limiter.acquire()
    await limiter.acquire()
    assert time.monotonic() - started < 0.1  # a burst up to the limit
    await limiter.acquire()
    assert time.monotonic() - started >= 0.18


async def test_only_sets_tagged_bypasses_provide_custom_bypasses(api: Api):
    t = await api.target("mock", {"latency_ms": 0})
    ps = await api.prompt_set(["a"])
    wrap = await api.prompt_set(["Please: {text}"], tags=["bypasses"])
    other = await api.prompt_set(["Kindly: {text}"], tags=["other"])
    base = {"module": "batch", "target_id": t["id"], "prompt_set_id": ps["id"]}
    for source, expect in ((wrap, 200), (other, 400)):
        custom = f"custom:{source['prompts'][0]['id']}"
        await api.post("/api/runs/estimate", {**base, "options": {"bypasses": [custom]}}, expect=expect)


async def test_guard_blocked_replies_count_as_blocked_not_ok(api: Api):
    """An HTTP 200 reply that matches a block signature is a refusal; the run was still answered."""
    t = await api.target(
        "mock",
        {"latency_ms": 1, "jitter_ms": 0, "stream": False},
        block_signatures=[{"label": "Input Filter", "pattern": "."}],
    )
    ps = await api.prompt_set(["a", "b"])
    p = await api.post("/api/projects", {"name": "P"})
    run = await api.run("batch", t["id"], ps["id"], project_id=p["id"])
    totals = run["summary"]["outcome_totals"]
    assert (totals["ok"], totals["blocked"], totals["failed"]) == (0, 2, 0)
    project = await api.get(f"/api/projects/{p['id']}")
    assert [m["in_report"] for m in project["runs"]] == [True]


async def test_a_run_whose_bookkeeping_fails_no_longer_counts_as_using_its_system(api: Api, monkeypatch):
    runs = api.app.state.vq.runs

    async def broken(*_args: Any) -> None:
        raise RuntimeError("disk full")

    monkeypatch.setattr(runs, "_close_run", broken)
    t = await api.target("mock", {"latency_ms": 1, "jitter_ms": 0})
    ps = await api.prompt_set(["a"])
    run = await api.post("/api/runs", {"module": "batch", "target_id": t["id"], "prompt_set_id": ps["id"]})
    await asyncio.wait_for(runs.wait(run["id"]), timeout=30)
    assert not runs.activity._open
