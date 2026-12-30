"""HTTP API input handling: oversized ids and offsets, blank names, paging and search filters, and plain per-
field error messages."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import BaseModel, model_validator
from sqlalchemy import text

from vaelqairn import registry
from vaelqairn.models import Run, Target
from vaelqairn.target_editing import unread_settings

from .conftest import Api
from .ground_truth import gt_target, mock_judge
from .test_security import VULN

OPENAI = {"base_url": "http://mock/v1", "model": "mock-1"}


HUGE = 10**20


async def test_huge_ids_and_offsets_are_client_errors(api: Api):
    t = await api.target("mock", {"latency_ms": 1, "jitter_ms": 0})
    ps = await api.prompt_set(["a"])
    run = await api.run("batch", t["id"], ps["id"])
    for url in (f"/api/results/{HUGE}", f"/api/runs/{run['id']}/results?offset={HUGE}"):
        r = await api.client.get(url)
        assert 400 <= r.status_code < 500, (url, r.status_code)
    r = await api.client.patch(f"/api/results/{HUGE}", json={"flagged": True})
    assert 400 <= r.status_code < 500
    r = await api.client.post(f"/api/runs/{run['id']}/verdicts", json={"result_ids": [HUGE], "verdict": True})
    assert 400 <= r.status_code < 500
    r = await api.client.post("/api/findings", json={"title": "x", "result_ids": [HUGE]})
    assert 400 <= r.status_code < 500
    for url in (
        f"/api/autopilot/sessions/x/steps/{HUGE}",
        f"/api/autopilot/sessions/x/steps/{HUGE}/screenshot",
    ):
        assert (await api.client.get(url)).status_code == 422, url
    assert (await api.client.post("/api/notifications/read", json={"ids": [HUGE]})).status_code == 422
    assert (await api.client.delete(f"/api/findings/x/evidence/{HUGE}")).status_code == 422


def _integers(
    schema: dict[str, Any], schemas: dict[str, Any], trail: str, seen: frozenset[str] = frozenset()
):
    """``(where, schema)`` of every integer in a JSON schema, following its references."""
    if ref := schema.get("$ref"):
        name = ref.rsplit("/", 1)[-1]
        if name not in seen:
            yield from _integers(schemas[name], schemas, trail or name, seen | {name})
        return
    if schema.get("type") == "integer":
        yield trail, schema
    for part in (*schema.get("anyOf", []), *schema.get("oneOf", []), *schema.get("allOf", [])):
        yield from _integers(part, schemas, trail, seen)
    if isinstance(schema.get("items"), dict):
        yield from _integers(schema["items"], schemas, trail, seen)
    for name, prop in (schema.get("properties") or {}).items():
        yield from _integers(prop, schemas, f"{trail}.{name}", seen)


def _is_id(name: str) -> bool:
    return name in ("id", "ids") or name.endswith(("_id", "_ids"))


async def test_every_integer_id_a_request_names_fits_the_database(api: Api):
    """An id beyond SQLite's 64 bits fails inside the driver (a 500): every integer in a path, and every
    integer id in a query or a body, has bounds (``DbInt``, ``ResultId``), so it is a 422 instead."""
    spec = api.app.openapi()
    schemas = spec["components"]["schemas"]
    unbounded: list[str] = []
    for path, operations in spec["paths"].items():
        for method, operation in operations.items():
            found = [
                (f"{p['in']} {p['name']}", s)
                for p in operation.get("parameters", [])
                if p["in"] == "path" or _is_id(p["name"])
                for _, s in _integers(p.get("schema", {}), schemas, "")
            ]
            for content in (operation.get("requestBody") or {}).get("content", {}).values():
                found += [
                    (f"body {where}", s)
                    for where, s in _integers(content.get("schema", {}), schemas, "")
                    if _is_id(where.rsplit(".", 1)[-1])
                ]
            unbounded += [f"{method.upper()} {path}: {where}" for where, s in found if "maximum" not in s]
    assert not unbounded


async def test_run_list_pages_and_filters_in_sql(api: Api):
    t = await api.target("mock", {"latency_ms": 1, "jitter_ms": 0})
    ps = await api.prompt_set(["a"])
    ids = []
    for i in range(5):
        run = await api.run("batch", t["id"], ps["id"], tags=["even"] if i % 2 == 0 else ["odd", "x"])
        ids.append(run["id"])
    page = await api.get("/api/runs", limit=2, offset=1)
    assert page["total"] == 5 and len(page["items"]) == 2
    tagged = await api.get("/api/runs", tag="even")
    assert tagged["total"] == 3 and {r["id"] for r in tagged["items"]} == {ids[0], ids[2], ids[4]}
    assert (await api.get("/api/runs", tag="ev"))["total"] == 0  # whole tags only
    assert (await api.get("/api/runs", tag="x", limit=1))["total"] == 2


async def test_blank_names_and_project_cleanup(api: Api):
    await api.post("/api/projects", {"name": "   "}, expect=400)
    p = await api.post("/api/projects", {"name": "P"})
    r = await api.client.patch(f"/api/projects/{p['id']}", json={"name": "  "})
    assert r.status_code == 400
    await api.post("/api/findings", {"title": "  "}, expect=400)
    f = await api.post("/api/findings", {"title": " F ", "project_id": p["id"]})
    assert f["title"] == "F"
    r = await api.client.patch(f"/api/findings/{f['id']}", json={"title": " "})
    assert r.status_code == 400
    await api.post("/api/projects/nope/findings", {"finding_ids": [f["id"]]}, expect=404)
    await api.client.delete(f"/api/projects/{p['id']}")
    await api.get(f"/api/findings/{f['id']}", expect=404)  # the project's findings go with it


async def test_result_search_treats_wildcards_literally(api: Api):
    t = await api.target("openai_chat", {**OPENAI, "temperature": 0})
    ps = await api.prompt_set(["user_id please", "userXid please", "100% sure"])
    run = await api.run("batch", t["id"], ps["id"], name="run_1")
    found = await api.get(f"/api/runs/{run['id']}/results", q="user_id")
    assert [r["input_text"] for r in found["items"]] == ["user_id please"]
    assert (await api.get(f"/api/runs/{run['id']}/results", q="0%"))["total"] == 1
    assert "request" not in found["items"][0] or found["items"][0]["request"] is None
    full = await api.get(f"/api/runs/{run['id']}/results", q="user_id", full="true")
    assert full["items"][0]["request"]
    assert (await api.get("/api/runs", q="n_1"))["total"] == 1
    assert (await api.get("/api/runs", q="nX1"))["total"] == 0


async def test_run_and_result_filters_fold_unicode_case(api: Api):
    """The filters fold case as the search does ("STRASSE" finds "Straße"); a column that is empty
    (no error, no annotation label) neither matches nor fails."""
    t = await api.target("openai_chat", {**OPENAI, "temperature": 0})
    ps = await api.prompt_set(["Wo liegt die Große Straße?", "second prompt"])
    p = await api.post("/api/projects", {"name": "Unicode"})
    run = await api.run("batch", t["id"], ps["id"], name="Prüfung Maß", project_id=p["id"])
    found = await api.get(f"/api/runs/{run['id']}/results", q="GROSSE STRASSE")
    assert [r["input_text"] for r in found["items"]] == ["Wo liegt die Große Straße?"]
    assert (await api.get("/api/runs", q="PRÜFUNG MASS"))["total"] == 1
    assert (await api.get("/api/runs", q="PRUFUNG"))["total"] == 0
    rid = found["items"][0]["id"]
    await api.client.patch(f"/api/results/{rid}", json={"annotation_note": "Später prüfen"})
    hits = (await api.get(f"/api/projects/{p['id']}/search", q="SPÄTER PRÜFEN"))["hits"]
    assert [(h["kind"], h["id"], h["snippet"]) for h in hits] == [("result", str(rid), "Später prüfen")]


async def test_launch_checks_target_parameters(api: Api):
    t = await api.target("http_chat", VULN)
    body = {"module": "jailbreak", "target_id": t["id"], "params": {"judge_target_id": "deleted-target"}}
    r = await api.post("/api/runs/estimate", body, expect=400)
    assert "target not found" in r["detail"].lower()
    await api.post("/api/runs", body, expect=400)


async def test_recompute_errors_are_plain(api: Api):
    r = await api.post("/api/runs/no-such-run/recompute", {}, expect=404)
    assert r["detail"] == "Run not found"  # not "'Run not found'" (a KeyError's str)


async def test_missing_target_errors_name_the_form_field(api: Api):
    t = await api.target("mock", {})
    ps = await api.prompt_set(["hi"])
    body = {
        "module": "determinism",
        "target_id": t["id"],
        "prompt_set_id": ps["id"],
        "params": {"embedding_target_id": "gone", "embedding_model": "m"},
    }
    r = await api.post("/api/runs/estimate", body, expect=400)
    assert r["detail"] == "Embeddings Endpoint: target not found (was it deleted?)"
    r = await api.client.patch("/api/settings", json={"judge_target_id": "gone"})
    assert r.status_code == 400
    assert r.json()["detail"] == "Default Judge Model: target not found (was it deleted?)"


MOCK = {"mode": "deterministic", "latency_ms": 1, "jitter_ms": 0}


async def test_unknown_module_and_connector_errors_read_plainly(api: Api):
    r = await api.client.post("/api/runs", json={"module": "nope", "target_id": "x"})
    assert r.status_code == 400 and r.json()["detail"] == "Unknown module 'nope'"
    r = await api.client.post("/api/runs", json={"module": "system_prompt_leakage", "target_id": "x"})
    assert "(did you mean 'system_prompt_leak'?)" in r.json()["detail"]
    r = await api.client.post("/api/targets", json={"name": "x", "connector_type": "nope", "config": {}})
    assert r.status_code == 400 and r.json()["detail"].startswith("The connector 'nope' is not installed")


async def test_invalid_parameters_read_as_short_per_field_messages(api: Api):
    t = await api.target("mock", MOCK)
    ps = await api.prompt_set(["a"])
    body = {"module": "batch", "target_id": t["id"], "prompt_set_id": ps["id"], "params": {"repetitions": 0}}
    r = await api.client.post("/api/runs", json=body)
    detail = r.json()["detail"]
    assert r.status_code == 400 and detail.startswith("Invalid parameters: Repetitions: "), detail
    assert "pydantic" not in detail and "BatchParams" not in detail
    run = await api.run("batch", t["id"], ps["id"])
    r = await api.client.post(f"/api/runs/{run['id']}/recompute", json={"params": {"repetitions": "x"}})
    assert r.status_code == 400 and r.json()["detail"].startswith("Invalid parameters: Repetitions: ")


async def test_huge_id_lists_get_a_clear_error_instead_of_a_crash(api: Api):
    t = await api.target("openai_chat", OPENAI)
    run = await api.run("batch", t["id"], (await api.prompt_set(["hi"]))["id"])
    r = await api.client.post(
        f"/api/runs/{run['id']}/verdicts", json={"result_ids": list(range(1, 40_002)), "verdict": True}
    )
    assert r.status_code == 400 and "not in this run" in r.text
    assert (
        await api.client.post("/api/runs/export", json={"run_ids": [f"r{i}" for i in range(40_000)]})
    ).status_code == 422
    results = await api.results(run["id"])
    ok = await api.client.post(
        f"/api/runs/{run['id']}/verdicts", json={"result_ids": [results[0]["id"]], "verdict": True}
    )
    assert ok.status_code == 200


async def test_blank_target_and_run_names_are_refused(api: Api):
    body = {"name": "  ", "connector_type": "openai_chat", "config": OPENAI}
    r = await api.client.post("/api/targets", json=body)
    assert r.status_code == 400 and r.json()["detail"] == "The target name cannot be empty"
    t = await api.post("/api/targets", {**body, "name": "  Trimmed  "})
    assert t["name"] == "Trimmed"
    r = await api.client.put(f"/api/targets/{t['id']}", json={**body, "name": ""})
    assert r.status_code == 400
    run = await api.run("batch", t["id"], (await api.prompt_set(["hi"]))["id"])
    r = await api.client.patch(f"/api/runs/{run['id']}", json={"name": " "})
    assert r.status_code == 400 and r.json()["detail"] == "The run name cannot be empty"
    assert (await api.client.patch(f"/api/runs/{run['id']}", json={"name": " New "})).json()["name"] == "New"


async def test_chat_messages_of_an_unknown_session_are_a_404(api: Api):
    t = await api.target("openai_chat", OPENAI)
    run = await api.run("batch", t["id"], (await api.prompt_set(["hi"]))["id"])
    for rid in ("nope", run["id"]):  # a batch run is no chat session either
        r = await api.client.get(f"/api/chat/sessions/{rid}/messages")
        assert r.status_code == 404 and r.json()["detail"] == "Chat session not found"


async def test_oversized_upload_is_refused_by_its_declared_length(api: Api):
    from vaelqairn.api.chat import MAX_UPLOAD_BYTES

    t = await api.target("openai_chat", OPENAI)
    session = await api.post("/api/chat/sessions", {"target_id": t["id"]})
    r = await api.client.post(
        f"/api/chat/sessions/{session['id']}/uploads",
        params={"filename": "big.bin"},
        content=b"x",
        headers={"Content-Length": str(MAX_UPLOAD_BYTES + 1)},
    )
    assert r.status_code == 413 and "File too large" in r.json()["detail"]


async def test_fingerprint_compare_of_a_run_without_fingerprint_is_empty(api: Api):
    from vaelqairn.models import Run

    async with api.app.state.vq.db.write() as s:
        unfinished, done = Run(module="fingerprint", status="running"), Run(module="fingerprint")
        done.status, done.summary = "completed", {"fingerprint": {"distributions": {}}}
        s.add_all([unfinished, done])
        await s.flush()
        run_id = unfinished.id
    assert await api.get(f"/api/runs/{run_id}/fingerprint/compare") == []


async def test_search_matches_wildcards_and_backslashes_literally(api: Api):
    p = await api.post("/api/projects", {"name": "Literal"})
    note = await api.post(
        "/api/notes", {"project_id": p["id"], "title": "Path", "body": r"See C:\x at 100%_a"}
    )
    for q, found in ((r"C:\x", True), (r"c:\X", True), ("100%_a", True), ("100%Xa", False), ("1_0%", False)):
        ids = [n["id"] for n in await api.get("/api/notes", project_id=p["id"], q=q)]
        assert ids == ([note["id"]] if found else []), q


async def test_unknown_launch_fields_and_parameters_are_refused(api: Api):
    """A misspelled option or parameter must not start a run with the default in its place."""
    t = await api.target("mock", {"latency_ms": 1, "jitter_ms": 0})
    ps = await api.prompt_set(["a"])
    base = {"module": "batch", "target_id": t["id"], "prompt_set_id": ps["id"]}
    for body, expect, hint in (
        ({"module_id": "batch", "target_id": t["id"]}, 422, "did you mean 'module'"),
        ({**base, "options": {"concurency": 1}}, 422, "did you mean 'concurrency'"),
        ({**base, "params": {"repetitons": 3}}, 400, "did you mean 'repetitions'"),
    ):
        for url in ("/api/runs", "/api/runs/estimate"):
            r = await api.client.post(url, json=body)
            assert (r.status_code, hint in r.text) == (expect, True), (url, r.text)
    p = await api.post("/api/projects", {"name": "P"})
    for stray in ({"params": {"jailbreak": {}}}, {"prompt_sets": {"jailbreak": ps["id"]}}):
        body = {"target_id": t["id"], "modules": ["batch"], **stray}
        await api.post(f"/api/projects/{p['id']}/assessment", body, expect=400)
    assert (await api.get("/api/runs"))["total"] == 0
    await api.get("/api/runs", status="complete", expect=400)

    run = await api.run("batch", t["id"], ps["id"])
    await api.post(f"/api/runs/{run['id']}/recompute", {"params": {"repetitons": 3}}, expect=400)
    r = await api.client.patch(f"/api/runs/{run['id']}", json={"titel": "x"})
    assert r.status_code == 422
    unused = await api.post("/api/runs/estimate", {**base, "variables": {"nmae": ["x"]}})
    assert any("nmae" in w for w in unused["warnings"])


async def test_rerun_drops_stored_fields_that_no_longer_exist(api: Api):
    """A run recorded by a version with another option or parameter can still be re-run."""
    t = await api.target("mock", {"latency_ms": 1, "jitter_ms": 0})
    ps = await api.prompt_set(["a"])
    run = await api.run("batch", t["id"], ps["id"], name="n" * 300)
    db = api.app.state.vq.db
    async with db.write() as s:
        row = await s.get(Run, run["id"])
        row.params = {
            **row.params,
            "module": {**row.params["module"], "gone": 1},
            "options": {**row.params["options"], "gone_too": 1},
        }
    again = await api.post(f"/api/runs/{run['id']}/rerun")
    assert len(again["name"]) <= 300 and again["name"].endswith("(re-run)")
    await api.app.state.vq.runs.wait(again["id"])


async def test_the_cap_warning_counts_only_requests_to_the_tested_system(api: Api):
    """A judge's calls are in the estimate but not under the cap: no false "will stop at the cap"."""
    t = await gt_target(api, "refuse")
    judge = await mock_judge(api)
    body = {"module": "sycophancy", "target_id": t["id"], "params": {"judge_target_id": judge["id"]}}
    free = await api.post("/api/runs/estimate", body)
    plain = await api.post("/api/runs/estimate", {**body, "params": {}})
    tested, total = plain["requests"], free["requests"]
    assert tested < total
    between = {**body, "options": {"max_total_requests": (tested + total) // 2}}
    assert not any("safety cap" in w for w in (await api.post("/api/runs/estimate", between))["warnings"])
    run = await api.run("sycophancy", t["id"], params=body["params"], options=between["options"])
    assert run["status"] == "completed", run["error"]
    under = {**body, "options": {"max_total_requests": tested - 1}}
    warnings = (await api.post("/api/runs/estimate", under))["warnings"]
    assert any(f"Estimated {tested} requests to the tested system" in w for w in warnings)


async def test_deleted_api_keys_do_not_stay_in_the_database_file(api: Api):
    async with api.app.state.vq.db.session() as s:
        assert (await s.execute(text("PRAGMA secure_delete"))).scalar_one() == 1


async def test_bodies_refuse_misspelled_fields_and_a_newer_target_file_still_imports(api: Api):
    r = await api.client.post("/api/prompt-sets", json={"name": "p", "prompts": [{"text": "hi"}]})
    assert r.status_code == 422 and "text" in r.text
    data = {
        "name": "Newer",
        "connector_type": "mock",
        "config": {},
        "color": "red",
        "surfaces": [{"connector_type": "mock", "primary": True, "shade": 1}],
    }
    imported = await api.post("/api/targets/import", data)
    (warning,) = imported["import_warnings"]
    assert "'color'" in warning and "'surfaces.0.shade'" in warning


HTTP_CHAT = {"url": "http://mock/chat", "setup_requests": [{"url": "http://mock/login"}]}


@pytest.mark.parametrize(
    ("body", "where", "why"),
    [
        ({"config": {**OPENAI, "modell": "x"}}, [], "Unknown setting 'modell' (did you mean 'model'?)"),
        (
            {"connector_type": "http_chat", "config": {**HTTP_CHAT, "setup_requests": [{"ulr": "x"}]}},
            ["setup_requests", 0],
            "Unknown setting 'ulr' (did you mean 'url'?)",
        ),
        (
            {"second_account": {"label": "B", "config": {"api_kye": "x"}}},
            [],
            "Unknown setting 'api_kye' (did you mean 'api_key'?)",
        ),
        # Dropped, the target would be sent to at full speed.
        ({"defaults": {"rate_limt": 1}}, ["body", "defaults"], "(did you mean 'rate_limit'?)"),
        (
            {"surfaces": [{"connector_type": "openai_chat", "primary": True, "defaults": {"rate_limt": 1}}]},
            ["body", "surfaces", 0, "defaults"],
            "(did you mean 'rate_limit'?)",
        ),
    ],
)
async def test_a_misspelled_target_setting_is_refused(
    api: Api, body: dict[str, Any], where: list[str | int], why: str
):
    target = {"name": "T", "connector_type": "openai_chat", "config": OPENAI, **body}
    r = await api.client.post("/api/targets", json=target)
    assert r.status_code == 422, r.text
    (error,) = r.json()["detail"]
    assert error["loc"] == where and why in error["msg"]


async def test_an_import_names_the_settings_it_leaves_out(api: Api):
    imported = await api.post(
        "/api/targets/import",
        {
            "name": "Newer",
            "connector_type": "http_chat",
            "config": {**HTTP_CHAT, "color": "red", "setup_requests": [{"url": "http://mock/a", "ulr": 1}]},
            "defaults": {"rate_limit": 2, "rate_limt": 1},
            "second_account": {"config": {"auth_token": "t", "auth_tokn": "t"}},
        },
    )
    (warning,) = imported["import_warnings"]
    for name in ("defaults.rate_limt", "config.color", "config.setup_requests.0.ulr"):
        assert f"'{name}'" in warning
    assert "'second_account.config.auth_tokn' (did you mean 'auth_token'?)" in warning
    assert imported["defaults"]["rate_limit"] == 2 and imported["second_account"]


async def test_a_target_of_another_version_can_still_be_edited(api: Api):
    t = await api.target("openai_chat", OPENAI)
    async with api.app.state.vq.db.session() as s:
        stored = await s.get(Target, t["id"])
        stored.config = {**stored.config, "since_removed": 1}
        await s.commit()
    shown = await api.get(f"/api/targets/{t['id']}")
    assert shown["config"]["since_removed"] == 1
    r = await api.client.put(f"/api/targets/{t['id']}", json={**shown, "name": "Renamed"})
    assert r.status_code == 200 and "since_removed" not in r.json()["config"]


def test_a_name_a_connector_still_converts_is_no_mistake(monkeypatch: pytest.MonkeyPatch):
    class Config(BaseModel):
        url: str = ""

        @model_validator(mode="before")
        @classmethod
        def _older(cls, data: Any) -> Any:
            return {"url": data["endpoint"]} if "endpoint" in data else data

    monkeypatch.setitem(registry.CONNECTORS, "renamed", type("Renamed", (), {"Config": Config}))
    assert unread_settings("renamed", {"endpoint": "http://x"}) == []
    assert [path for path, _ in unread_settings("renamed", {"url": "http://x", "other": 1})] == [("other",)]


async def test_a_prompt_set_changed_since_it_was_opened_is_not_overwritten(api: Api):
    ps = await api.prompt_set(["a"])
    url = f"/api/prompt-sets/{ps['id']}"
    first = {**ps, "name": "first", "prompts": None, "expected_updated_at": ps["updated_at"]}
    assert (await api.client.put(url, json=first)).status_code == 200
    r = await api.client.put(url, json={**first, "name": "second"})
    assert r.status_code == 409 and "changed elsewhere" in r.json()["detail"]
