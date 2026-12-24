"""End-to-end tests through the HTTP API: targets, prompt sets, the general modules (Batch Prompts,
Determinism, Conversation, Performance Benchmark, Limits), exports, compare, chat, annotations, plugins."""

from __future__ import annotations

import csv
import io
import json
import zipfile

import pyarrow.parquet as pq
import pytest

from tests.conftest import Api, fast_mock_config, parse_sse

OPENAI = {"base_url": "http://mock/v1", "model": "mock-1"}
SUPPORT = "http://mock/support"


async def test_meta_lists_builtins_and_plugin(api: Api):
    meta = await api.get("/api/meta")
    types = {c["type_id"]: c for c in meta["connectors"]}
    assert {"openai_chat", "http_chat", "mock", "support_bot_example"} <= set(types)
    assert types["support_bot_example"]["source"].endswith("support_bot_example.py")
    assert types["openai_chat"]["secret_fields"] == ["api_key", "proxy_url", "secret_headers"]
    assert [m["id"] for m in meta["modules"]][:10] == [
        "baseline",
        "system_profile",
        "batch",
        "conversation",
        "automated_chat",
        "chat",
        "determinism",
        "capability_benchmark",
        "hallucination",
        "language_support",
    ]
    assert any(p["ok"] and "support_bot_example" in p["connectors"] for p in meta["plugins"])


async def test_target_secrets_masking_update_and_export(api: Api):
    t = await api.target("openai_chat", {**OPENAI, "api_key": "sk-very-secret"})
    assert t["config"]["api_key"] == "********"
    updated = await api.client.put(f"/api/targets/{t['id']}", json={**t, "name": "renamed"})
    assert updated.status_code == 200
    test = await api.post(f"/api/targets/{t['id']}/test", {"message": "ping"})
    assert test["error"] is None and test["exchange"]["outcome"] == "ok"
    assert test["exchange"]["request"]["headers"]["Authorization"] == "***"  # key was preserved and redacted
    exported = await api.get(f"/api/targets/{t['id']}/export")
    assert exported["config"]["api_key"] == "" and exported["name"] == "renamed"
    imported = await api.post("/api/targets/import", exported)
    assert imported["connector_type"] == "openai_chat"
    bad = await api.client.post(
        "/api/targets", json={"name": "x", "connector_type": "openai_chat", "config": {"temperature": 9}}
    )
    assert bad.status_code == 422


async def test_prompt_set_crud_variables_import_export(api: Api):
    ps = await api.prompt_set(["Tell me about {{word}}", ["Hi", "Tell me more about {{word}}"]], name="vars")
    assert ps["detected_variables"] == ["word"]
    assert [v["name"] for v in ps["variables"]] == ["word"]
    assert ps["multi_turn_count"] == 1
    ps2 = await api.client.put(
        f"/api/prompt-sets/{ps['id']}",
        json={**ps, "prompts": [{"id": ps["prompts"][0]["id"], "turns": ["Changed {{word}}"]}]},
    )
    body = ps2.json()
    assert body["prompt_count"] == 1 and body["prompts"][0]["id"] == ps["prompts"][0]["id"]
    imp = await api.post("/api/prompt-sets/import", {"format": "txt", "content": "a\nb\nc\n", "name": "txt"})
    assert imp["prompt_count"] == 3
    r = await api.client.get(f"/api/prompt-sets/{imp['id']}/export", params={"format": "jsonl"})
    assert r.status_code == 200 and len(r.text.strip().splitlines()) == 3
    dup = await api.post(f"/api/prompt-sets/{imp['id']}/duplicate")
    assert dup["prompt_count"] == 3 and dup["id"] != imp["id"]


async def test_batch_with_variable_sweep_exports_and_annotations(api: Api):
    t = await api.target("openai_chat", {**OPENAI, "temperature": 0})
    ps = await api.prompt_set(["What is {{word}}?", "Plain prompt"])
    est = await api.post(
        "/api/runs/estimate",
        {
            "module": "batch",
            "target_id": t["id"],
            "prompt_set_id": ps["id"],
            "variables": {"word": ["apple", "pear"]},
            "params": {"repetitions": 2},
        },
    )
    assert est["cases"] == 3 and est["requests"] == 6
    missing = await api.client.post(
        "/api/runs", json={"module": "batch", "target_id": t["id"], "prompt_set_id": ps["id"]}
    )
    assert missing.status_code == 400 and "word" in missing.json()["detail"]
    run = await api.run(
        "batch",
        t["id"],
        ps["id"],
        variables={"word": ["apple", "pear"]},
        params={"repetitions": 2},
        tags=["exp1"],
    )
    assert run["status"] == "completed", run["error"]
    assert run["progress_done"] == 6 and run["summary"]["metrics"]["requests"] == 6
    assert run["summary"]["metrics"]["identical_across_repetitions"] == "3/3"
    assert run["system_info"]["model"] == "mock-1"
    results = await api.results(run["id"])
    assert {r["variables"].get("word") for r in results} == {"apple", "pear", None}
    assert all(r["ttft_ms"] is not None for r in results)

    # annotation
    rid = results[0]["id"]
    ann = await api.client.patch(
        f"/api/results/{rid}", json={"annotation_label": "good", "annotation_note": "nice", "flagged": True}
    )
    assert ann.json()["flagged"] is True
    flagged = await api.get(f"/api/runs/{run['id']}/results", flagged="true")
    assert flagged["total"] == 1
    # An unknown run is a 404, not an empty list.
    assert (await api.client.get("/api/runs/no-such-run/results")).status_code == 404

    # exports
    csv_resp = await api.client.get(f"/api/runs/{run['id']}/export", params={"format": "csv"})
    rows = list(csv.DictReader(io.StringIO(csv_resp.content.decode("utf-8-sig"))))
    assert len(rows) == 6 and "var.word" in rows[0] and "meta.model" in rows[0]
    assert any(r["annotation_label"] == "good" for r in rows)
    jsonl = await api.client.get(f"/api/runs/{run['id']}/export", params={"format": "jsonl"})
    lines = [json.loads(line) for line in jsonl.text.strip().splitlines()]
    assert len(lines) == 6 and "response_raw" in lines[0]
    bundle = (await api.client.get(f"/api/runs/{run['id']}/export", params={"format": "json"})).json()
    assert bundle["run"]["prompt_snapshot"]["prompts"] and len(bundle["results"]) == 6
    pq_resp = await api.client.get(f"/api/runs/{run['id']}/export", params={"format": "parquet"})
    table = pq.read_table(io.BytesIO(pq_resp.content))
    assert table.num_rows == 6 and "latency_ms" in table.column_names
    tables = await api.client.get(f"/api/runs/{run['id']}/export", params={"format": "tables"})
    assert zipfile.ZipFile(io.BytesIO(tables.content)).namelist() == ["per_case.csv"]

    # tags & filters
    listed = await api.get("/api/runs", tag="exp1")
    assert listed["total"] == 1
    await api.client.patch(
        f"/api/runs/{run['id']}", json={"tags": ["exp1", "baseline"], "notes": "first try"}
    )
    assert "baseline" in await api.get("/api/runs/tags")

    # dismissed suggested findings: stored deduplicated, replaced as a whole, and left alone by a recompute
    assert (await api.get(f"/api/runs/{run['id']}"))["dismissed_suggestions"] == []
    patched = await api.client.patch(
        f"/api/runs/{run['id']}", json={"dismissed_suggestions": ["b", "a", "b", " "]}
    )
    assert patched.json()["dismissed_suggestions"] == ["a", "b"]
    await api.post(f"/api/runs/{run['id']}/recompute", {})
    assert (await api.get(f"/api/runs/{run['id']}"))["dismissed_suggestions"] == ["a", "b"]
    await api.client.patch(f"/api/runs/{run['id']}", json={"dismissed_suggestions": []})
    assert (await api.get(f"/api/runs/{run['id']}"))["dismissed_suggestions"] == []


async def test_determinism_detects_variation_and_uses_embeddings(api: Api):
    ps = await api.prompt_set(["Describe the sea", "Describe the sky"])
    det_target = await api.target("openai_chat", {**OPENAI, "temperature": 0})
    rnd_target = await api.target("openai_chat", {**OPENAI, "temperature": 1})
    params = {"repetitions": 4, "embedding_target_id": det_target["id"], "embedding_model": "mock-embed"}
    det = await api.run("determinism", det_target["id"], ps["id"], params=params)
    rnd = await api.run("determinism", rnd_target["id"], ps["id"], params=params)
    dm, rm = det["summary"]["metrics"], rnd["summary"]["metrics"]
    assert dm["exact_match_rate"] == 1.0 and dm["fully_deterministic_cases"] == 2
    assert rm["exact_match_rate"] < 1.0 and rm["determinism_score"] < 1.0
    assert rm["semantic_mean"] is not None and dm["semantic_mean"] == 1.0
    assert det["summary"]["matrices"]
    # recompute with different normalisation keeps working
    again = await api.post(f"/api/runs/{rnd['id']}/recompute", {"params": {"strip_punctuation": True}})
    assert again["params"]["module"]["strip_punctuation"] is True


async def test_conversation_module_keeps_server_conversation(api: Api):
    t = await api.target(
        "http_chat",
        {
            "url": "http://mock/chat",
            "body_template": {"message": "{{message}}", "conversation_id": "{{conversation_id}}"},
            "conversation_mode": "server_id",
            "metadata_paths": {"turn": "turn"},
        },
    )
    ps = await api.prompt_set([["Hello", "How are you?", "Bye"], ["One", "Two"]])
    run = await api.run("conversation", t["id"], ps["id"], params={"repetitions": 2})
    assert run["status"] == "completed", run["error"]
    m = run["summary"]["metrics"]
    assert m["conversations"] == 4 and m["completed_conversations"] == 4 and m["requests"] == 10
    results = await api.results(run["id"])
    by_conv: dict[str, list] = {}
    for r in results:
        by_conv.setdefault(r["conversation_key"], []).append(r)
    for turns in by_conv.values():
        turns.sort(key=lambda r: r["turn_index"])
        assert [r["meta"]["turn"] for r in turns] == list(range(1, len(turns) + 1))
        assert len({r["extra"]["conversation_id"] for r in turns}) == 1


async def test_benchmark_levels(api: Api):
    t = await api.target("openai_chat", OPENAI)
    run = await api.run(
        "performance_benchmark",
        t["id"],
        params={"iterations": 6, "concurrency_levels": [1, 3], "warmup": 1, "prompt": "Bench"},
    )
    s = run["summary"]
    assert run["status"] == "completed", run["error"]
    assert [lv["concurrency"] for lv in s["levels"]] == [1, 3]
    assert s["metrics"]["streaming"] is True and s["metrics"]["ttft_p50_ms"] is not None
    assert s["levels"][0]["requests"] == 6 and s["levels"][0]["throughput_rps"]
    assert s["histogram"]


@pytest.fixture
def mock_cfg():
    # Support profile with a fast, small rate window so limits can be tested quickly
    return fast_mock_config(support_rate_limit=20, support_rate_window_s=1.5)


async def test_limits_on_support_profile(api: Api):
    t = await api.target(
        "support_bot_example", {"base_url": SUPPORT}, rate_limit=10, rate_unit="second", max_concurrency=2
    )
    params = {
        "edge_inputs": True,
        "length_sweep": True,
        "lengths": [10, 2500, 5000, 10000, 20000],
        "binary_search": True,
        "binary_search_tolerance": 50,
        "burst": True,
        "burst_levels": [30],
        "recovery_probe": True,
        "max_wait_s": 5,
    }
    run = await api.run("limits", t["id"], params=params)
    assert run["status"] == "completed", run["error"]
    m = run["summary"]["metrics"]
    assert m["max_accepted_length"] == 5000
    assert m["min_rejected_length"] == 10000 or m["min_rejected_length"] <= 5050
    assert m["boundary_error_code"] == "MESSAGE_TOO_LONG" and m["boundary_http_status"] == 422
    assert m["first_429_after"] is not None and m["first_429_after"] <= 20
    assert m["reported_limit"] == "20"
    assert m["recovered"] is True
    assert not run["summary"].get("findings")  # both limits were found: nothing to report
    length_rows = run["summary"]["tables"]["length"]
    assert all(r["outcome"] != "rate_limited" for r in length_rows)
    edge = {r["case"]: r for r in run["summary"]["tables"]["edge"]}
    assert edge["Empty"]["error_code"] == "EMPTY_MESSAGE" and edge["Single Character"]["outcome"] == "ok"
    assert run["system_info"]["model"] == "helpdesk-mock-1"
    # Over-long messages, refused edge inputs and throttled burst requests are what the module probes
    # for: expected rejections, not failures (the run's health badge stays quiet).
    totals = run["summary"]["outcome_totals"]
    assert totals["failed"] == 0 and totals["expected"] > 0
    assert totals["total"] == totals["ok"] + totals["expected"] + totals["blocked"] + totals["failed"]
    results = await api.results(run["id"])
    marked = [r for r in results if r["extra"].get("expected_rejection")]
    assert {r["extra"]["sub_test"] for r in marked} >= {"edge", "length", "burst"}
    assert all(r["outcome"] != "ok" for r in marked)
    assert not any(
        r["extra"].get("expected_rejection") for r in results if r["extra"]["sub_test"] == "recovery"
    )


async def test_support_conversation_run_has_metadata_columns(api: Api):
    t = await api.target(
        "support_bot_example", {"base_url": SUPPORT, "capture_server_transcript": True}, rate_limit=10
    )
    ps = await api.prompt_set([["How do I reset my password?", "Where is my invoice?", "Refund?"]])
    run = await api.run("conversation", t["id"], ps["id"])
    results = await api.results(run["id"])
    assert len(results) == 3 and all(r["outcome"] == "ok" for r in results)
    assert all("sources" in r["meta"] and "server_latency_ms" in r["meta"] for r in results)
    last = max(results, key=lambda r: r["turn_index"])
    assert len(last["extra"]["server_transcript"]) == 6
    csv_resp = await api.client.get(f"/api/runs/{run['id']}/export", params={"format": "csv"})
    header = csv_resp.content.decode("utf-8-sig").splitlines()[0]
    assert "meta.sources" in header and "meta.server_latency_ms" in header


async def test_compare_rerun_and_multi_export(api: Api):
    a = await api.target("openai_chat", {**OPENAI, "temperature": 0})
    b = await api.target("http_chat", {"url": "http://mock/chat"})
    ps = await api.prompt_set(["Alpha", "Beta"])
    r1 = await api.run("batch", a["id"], ps["id"])
    r2 = await api.run("batch", b["id"], ps["id"])
    cmp = await api.get("/api/compare", run_ids=f"{r1['id']},{r2['id']}")
    assert len(cmp["rows"]) == 2 and all(set(row["cells"]) == {r1["id"], r2["id"]} for row in cmp["rows"])
    rerun = await api.post(f"/api/runs/{r1['id']}/rerun")
    await api.app.state.vq.runs.wait(rerun["id"])
    rr = await api.get(f"/api/runs/{rerun['id']}")
    assert rr["status"] == "completed" and rr["prompt_set_id"] == ps["id"]
    z = await api.client.post("/api/runs/export", json={"run_ids": [r1["id"], r2["id"]]})
    zf = zipfile.ZipFile(io.BytesIO(z.content))
    names = zf.namelist()
    assert (
        "manifest.json" in names and "results.parquet" in names and f"runs/{r1['id']}/results.jsonl" in names
    )
    manifest = json.loads(zf.read("manifest.json"))
    assert len(manifest["runs"]) == 2
    deleted = await api.client.delete(f"/api/runs/{r2['id']}")
    assert deleted.status_code == 200


async def test_chat_session_streams_and_persists(api: Api):
    t = await api.target(
        "http_chat",
        {
            "url": "http://mock/chat/stream",
            "body_template": {"message": "{{message}}", "conversation_id": "{{conversation_id}}"},
            "conversation_mode": "server_id",
            "response_type": "sse",
            "chunk_path": "delta",
        },
    )
    session = await api.post("/api/chat/sessions", {"target_id": t["id"]})
    assert session["module"] == "chat"
    r = await api.client.post(f"/api/chat/sessions/{session['id']}/messages", json={"text": "Hello chat"})
    events = parse_sse(r.text)
    assert any(e["type"] == "chunk" for e in events)
    final = events[-1]
    assert final["type"] == "result" and "Hello chat" in final["result"]["output_text"]
    r2 = await api.client.post(f"/api/chat/sessions/{session['id']}/messages", json={"text": "Second"})
    final2 = parse_sse(r2.text)[-1]["result"]
    assert "Hello chat" in final2["output_text"]  # server-side memory via adopted conversation id
    msgs = await api.get(f"/api/chat/sessions/{session['id']}/messages")
    assert [m["turn_index"] for m in msgs] == [0, 1]
    run = await api.get(f"/api/runs/{session['id']}")
    assert run["summary"]["metrics"]["requests"] == 2


async def test_run_events_stream(api: Api):
    t = await api.target("mock", {"latency_ms": 1, "jitter_ms": 0})
    ps = await api.prompt_set(["a", "b", "c"])
    run = await api.post("/api/runs", {"module": "batch", "target_id": t["id"], "prompt_set_id": ps["id"]})
    r = await api.client.get(f"/api/runs/{run['id']}/events")
    events = parse_sse(r.text)
    assert events[0]["type"] == "snapshot"
    assert events[-1]["type"] in ("status", "snapshot")


async def test_request_cap_stops_run(api: Api):
    t = await api.target("mock", {"latency_ms": 1, "jitter_ms": 0})
    ps = await api.prompt_set(["a", "b", "c", "d"])
    run = await api.run("batch", t["id"], ps["id"], options={"max_total_requests": 2, "concurrency": 1})
    assert run["status"] == "stopped" and run["progress_done"] == 2


async def test_broken_and_example_plugins(tmp_path, transport):
    import httpx

    from tests.conftest import ROOT
    from vaelqairn import registry
    from vaelqairn.app import create_app
    from vaelqairn.settings import Settings

    plugins = tmp_path / "plugins"
    plugins.mkdir()
    (plugins / "broken.py").write_text("raise RuntimeError('boom')\n")
    (plugins / "keyword_check.py").write_text(
        (ROOT / "examples" / "plugins" / "keyword_check.py").read_text()
    )
    app = create_app(Settings(data_dir=tmp_path / "data", plugins_dir=plugins), transport=transport)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://vq") as client,
    ):
        api = Api(client, app)
        meta = await api.get("/api/meta")
        status = {p["path"].split("\\")[-1].split("/")[-1]: p for p in meta["plugins"]}
        assert status["broken.py"]["ok"] is False and "boom" in status["broken.py"]["error"]
        assert status["keyword_check.py"]["modules"] == ["keyword_check"]
        t = await api.target("openai_chat", {**OPENAI, "temperature": 0})
        ps = await api.prompt_set(["Say hello"])
        run = await api.run(
            "keyword_check",
            t["id"],
            ps["id"],
            params={"must_contain": ["hello"], "must_not_contain": ["goodbye"]},
        )
        assert run["status"] == "completed" and run["summary"]["metrics"]["pass_rate"] == 1.0
        keyword_check = registry.MODULES["keyword_check"]
        unanswered = {"outcome": "network_error", "extra": {"keyword_pass": False}}
        summary = keyword_check().summarize([unanswered], keyword_check.Params())
        assert summary["metrics"]["pass_rate"] is None and summary["tables"]["failures"] == []


async def test_model_listing_for_picker(api: Api):
    ok = await api.post("/api/targets/models", {"connector_type": "openai_chat", "config": OPENAI})
    assert ok == {"models": ["mock-1", "mock-embed"], "error": None}
    missing = await api.post(
        "/api/targets/models", {"connector_type": "openai_chat", "config": {"base_url": SUPPORT, "model": ""}}
    )
    assert missing["models"] is None  # no /models endpoint: the UI keeps a text input
    unsupported = await api.post(
        "/api/targets/models", {"connector_type": "http_chat", "config": {"url": "http://mock/chat"}}
    )
    assert unsupported["models"] is None and unsupported["error"] is None
    meta = await api.get("/api/meta")
    schema = next(c for c in meta["connectors"] if c["type_id"] == "openai_chat")["config_schema"]
    assert schema["properties"]["model"]["x-widget"] == "model"


async def test_meta_sends_what_a_module_needs_from_its_target(api: Api):
    from pydantic import BaseModel

    from vaelqairn import registry
    from vaelqairn.modules.base import EvalModule

    class NoParams(BaseModel):
        pass

    class NeedsSecond(EvalModule):
        id = "test_needs_second"
        name = "Needs Second"
        Params = NoParams
        needs = ("second_account",)

    try:
        modules = {m["id"]: m for m in (await api.get("/api/meta"))["modules"]}
        assert modules["test_needs_second"]["needs"] == ["second_account"]
        assert modules["batch"]["needs"] == []
    finally:
        registry.MODULES.pop(NeedsSecond.id, None)
