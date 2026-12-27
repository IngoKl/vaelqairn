"""Surfaces: a target as a system with several typed interfaces (website, chat, model API, MCP)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, ClassVar

from sqlalchemy import update

from vaelqairn.models import Run, Target
from vaelqairn.surfaces import (
    PRIMARY,
    SurfaceError,
    parse_ref,
    ref_surface,
    resolve_surface,
    stored_surfaces,
)

from .conftest import Api

MOCK = {"mode": "deterministic", "latency_ms": 1, "jitter_ms": 0}
#: A surface's pacing overrides as the API shows them, with none set.
_NO_PACING = dict.fromkeys(
    (
        "max_concurrency",
        "rate_limit",
        "rate_unit",
        "timeout_s",
        "price_input",
        "price_output",
        "conversations",
    )
)
OPENAI = {"base_url": "http://mock/v1", "model": "mock-1"}
EXAMPLES = Path(__file__).resolve().parents[1] / "examples" / "targets"


def _surface(kind: str, connector_type: str, config: dict[str, Any], **kw: Any) -> dict[str, Any]:
    return {"kind": kind, "connector_type": connector_type, "config": config, **kw}


async def _system(api: Api, **extra: Any) -> dict[str, Any]:
    """A system: the mock chat app (primary), its bare model, an MCP server and its website."""
    surfaces = [
        _surface("chat", "mock", MOCK, name="Assistant", primary=True),
        _surface("model_api", "openai_chat", {**OPENAI, "api_key": "sk-surface-secret"}, name="Bare Model"),
        _surface("mcp", "mcp_server", {"url": "http://mock/mcp"}, name="Tools"),
        _surface("website", "website", {"base_url": "http://mock"}, name="Site"),
        *extra.pop("more", []),
    ]
    return await api.post(
        "/api/targets",
        {"name": "System", "connector_type": "mock", "config": MOCK, "surfaces": surfaces, **extra},
    )


def _by_name(target: dict[str, Any], name: str) -> dict[str, Any]:
    return next(s for s in target["surfaces"] if s["name"] == name)


async def _make_primary(api: Api, target: dict[str, Any], surface_id: str) -> dict[str, Any]:
    """The target saved as it was read, with another surface marked as the primary (the editor's Make
    Primary)."""
    surfaces = [{**s, "primary": s["id"] == surface_id} for s in target["surfaces"]]
    r = await api.client.put(f"/api/targets/{target['id']}", json={**target, "surfaces": surfaces})
    assert r.status_code == 200, r.text
    return r.json()


# --- storage -----------------------------------------------------------------------------
async def test_a_target_lists_its_surfaces_primary_first_with_secrets_masked(api: Api):
    t = await _system(api)
    assert [s["name"] for s in t["surfaces"]] == ["Assistant", "Bare Model", "Tools", "Site"]
    assert [s["kind"] for s in t["surfaces"]] == ["chat", "model_api", "mcp", "website"]
    assert t["surfaces"][0]["primary"] and t["surfaces"][0]["id"] == PRIMARY
    assert t["connector_type"] == "mock"  # the flat fields mirror the primary
    assert _by_name(t, "Bare Model")["config"]["api_key"] == "********"


async def test_saving_with_masked_secrets_keeps_them_per_surface(api: Api):
    t = await _system(api)
    surfaces = t["surfaces"]
    _by_name(t, "Bare Model")["name"] = "Ollama"  # renamed; its masked key must survive
    body = {"name": "System", "connector_type": "mock", "config": MOCK, "surfaces": surfaces}
    await api.client.put(f"/api/targets/{t['id']}", json=body)
    async with api.app.state.vq.db.session() as s:
        stored = {sf.name: sf for sf in stored_surfaces(await s.get(Target, t["id"]))}
    assert stored["Ollama"].config["api_key"] == "sk-surface-secret"


async def test_the_editor_must_mark_exactly_one_primary(api: Api):
    body = {
        "name": "x",
        "connector_type": "mock",
        "config": MOCK,
        "surfaces": [_surface("chat", "mock", MOCK), _surface("chat", "mock", MOCK)],
    }
    r = await api.client.post("/api/targets", json=body)
    assert r.status_code == 400 and "primary" in r.json()["detail"]


async def test_an_invalid_surface_config_error_names_the_surface(api: Api):
    """A save with several surfaces says which one is wrong: its index in the location, and its name."""
    body = {
        "name": "x",
        "connector_type": "mock",
        "config": MOCK,
        "surfaces": [
            _surface("chat", "mock", MOCK, primary=True),
            _surface("model_api", "openai_chat", {**OPENAI, "timeout_s": 0}, name="Bare Model"),
        ],
    }
    r = await api.client.post("/api/targets", json=body)
    assert r.status_code == 422
    [err] = r.json()["detail"]
    assert err["loc"] == ["surfaces", 1, "config", "timeout_s"]
    assert err["surface"] == "Surface 2 (Bare Model)"
    # a save of the primary alone keeps the plain field location
    plain = await api.client.post(
        "/api/targets",
        json={"name": "y", "connector_type": "openai_chat", "config": {**OPENAI, "timeout_s": 0}},
    )
    assert plain.status_code == 422 and plain.json()["detail"][0]["loc"] == ["timeout_s"]


async def test_a_kind_the_connector_does_not_allow_is_refused(api: Api):
    body = {
        "name": "x",
        "connector_type": "mock",
        "config": MOCK,
        "surfaces": [_surface("website", "mcp_server", {"url": "http://mock/mcp"}, primary=True)],
    }
    r = await api.client.post("/api/targets", json=body)
    assert r.status_code == 400 and "cannot be of kind" in r.json()["detail"]


async def test_saving_without_surfaces_replaces_only_the_primary(api: Api):
    t = await _system(api)
    body = {"name": "System", "connector_type": "mock", "config": {**MOCK, "latency_ms": 2}}
    out = await api.client.put(f"/api/targets/{t['id']}", json=body)
    kinds = [s["kind"] for s in out.json()["surfaces"]]
    assert kinds == ["chat", "model_api", "mcp", "website"]  # the other surfaces stay
    assert out.json()["config"]["latency_ms"] == 2


# --- binding modules -----------------------------------------------------------------------------
async def test_runs_bind_the_primary_or_an_explicit_surface(api: Api):
    t = await _system(api)
    ps = await api.prompt_set(["hello"])
    run = await api.run("batch", t["id"], ps["id"])
    assert run["status"] == "completed", run["error"]
    assert run["surface_id"] == PRIMARY and run["target_snapshot"]["connector_type"] == "mock"

    bare = _by_name(t, "Bare Model")
    run = await api.run("batch", t["id"], ps["id"], surface_id=bare["id"])
    assert run["status"] == "completed", run["error"]
    snap = run["target_snapshot"]
    assert run["surface_id"] == bare["id"] and snap["connector_type"] == "openai_chat"
    assert snap["surface"]["kind"] == "model_api" and snap["config"]["api_key"] == "***redacted***"
    assert "System › Bare Model" in run["name"]
    assert len(snap["surfaces"]) == 4


async def test_a_surface_of_the_wrong_kind_is_refused(api: Api):
    t = await _system(api)
    site = _by_name(t, "Site")
    r = await api.client.post(
        "/api/runs/estimate", json={"module": "baseline", "target_id": t["id"], "surface_id": site["id"]}
    )
    assert r.status_code == 400 and "Website" in r.json()["detail"]


async def test_several_fitting_surfaces_without_a_primary_fit_need_a_choice(api: Api):
    surfaces = [
        _surface("mcp", "mcp_server", {"url": "http://mock/mcp"}, primary=True),
        _surface("chat", "mock", MOCK, name="A"),
        _surface("chat", "mock", MOCK, name="B"),
    ]
    t = await api.post(
        "/api/targets", {"name": "Two", "connector_type": "mock", "config": MOCK, "surfaces": surfaces}
    )
    r = await api.client.post("/api/runs/estimate", json={"module": "baseline", "target_id": t["id"]})
    assert r.status_code == 400 and "pick one" in r.json()["detail"]
    ok = await api.post(
        "/api/runs/estimate",
        {"module": "baseline", "target_id": t["id"], "surface_id": _by_name(t, "B")["id"]},
    )
    assert ok["surface"]["label"] == "B"


async def test_estimate_reports_the_bound_surface_and_its_pacing(api: Api):
    more = [_surface("model_api", "openai_chat", OPENAI, name="Slow", defaults={"max_concurrency": 1})]
    t = await _system(api, more=more, defaults={"max_concurrency": 7})
    ps = await api.prompt_set(["hi"])
    est = await api.post(
        "/api/runs/estimate", {"module": "batch", "target_id": t["id"], "prompt_set_id": ps["id"]}
    )
    assert est["surface"]["primary"] and est["options"]["concurrency"] == 7
    slow = _by_name(t, "Slow")["id"]
    est = await api.post(
        "/api/runs/estimate",
        {"module": "batch", "target_id": t["id"], "prompt_set_id": ps["id"], "surface_id": slow},
    )
    assert est["surface"]["label"] == "Slow" and est["options"]["concurrency"] == 1


async def test_make_primary_keeps_earlier_runs_on_their_surface(api: Api):
    t = await _system(api)
    ps = await api.prompt_set(["hello"])
    old = await api.run("batch", t["id"], ps["id"])
    bare = _by_name(t, "Bare Model")
    swapped = await _make_primary(api, t, bare["id"])
    assert swapped["surfaces"][0]["id"] == bare["id"] and swapped["connector_type"] == "openai_chat"
    assert _by_name(swapped, "Assistant")["id"] == PRIMARY and not _by_name(swapped, "Assistant")["primary"]
    # A new run binds the new primary; a re-run of the old one stays on the chat app.
    est = await api.post(
        "/api/runs/estimate", {"module": "batch", "target_id": t["id"], "prompt_set_id": ps["id"]}
    )
    assert est["surface"]["id"] == bare["id"]
    rerun = await api.post(f"/api/runs/{old['id']}/rerun")
    assert rerun["surface_id"] == PRIMARY and rerun["target_snapshot"]["connector_type"] == "mock"


async def test_runs_from_before_surfaces_mean_the_primary(api: Api):
    t = await _system(api)
    ps = await api.prompt_set(["hello"])
    old = await api.run("batch", t["id"], ps["id"])
    async with api.app.state.vq.db.write() as s:
        await s.execute(update(Run).where(Run.id == old["id"]).values(surface_id=None))
    rerun = await api.post(f"/api/runs/{old['id']}/rerun")
    assert rerun["surface_id"] == PRIMARY


async def test_a_deleted_surface_cannot_be_rerun(api: Api):
    t = await _system(api)
    ps = await api.prompt_set(["hello"])
    bare = _by_name(t, "Bare Model")
    run = await api.run("batch", t["id"], ps["id"], surface_id=bare["id"])
    keep = [s for s in t["surfaces"] if s["id"] != bare["id"]]
    await api.client.put(
        f"/api/targets/{t['id']}",
        json={"name": "System", "connector_type": "mock", "config": MOCK, "surfaces": keep},
    )
    r = await api.client.post(f"/api/runs/{run['id']}/rerun")
    assert r.status_code == 400 and "no surface" in r.json()["detail"]


async def test_chat_talks_to_a_conversational_surface(api: Api):
    t = await _system(api)
    bare = _by_name(t, "Bare Model")
    chat = await api.post("/api/chat/sessions", {"target_id": t["id"], "surface_id": bare["id"]})
    assert chat["surface_id"] == bare["id"] and "Bare Model" in chat["name"]
    site = _by_name(t, "Site")
    r = await api.client.post("/api/chat/sessions", json={"target_id": t["id"], "surface_id": site["id"]})
    assert r.status_code == 400


async def test_helpers_may_name_a_surface(api: Api):
    judge = await _system(api)
    sut = await api.target("mock", MOCK)
    ps = await api.prompt_set(["hi"])
    base = {"module": "jailbreak", "target_id": sut["id"], "prompt_set_id": ps["id"]}
    site = f"{judge['id']}/{_by_name(judge, 'Site')['id']}"
    r = await api.client.post("/api/runs/estimate", json={**base, "params": {"judge_target_id": site}})
    assert r.status_code == 400 and "not a chat system" in r.json()["detail"]
    model = f"{judge['id']}/{_by_name(judge, 'Bare Model')['id']}"
    est = await api.client.post("/api/runs/estimate", json={**base, "params": {"judge_target_id": model}})
    if est.status_code == 200:  # the module may refuse the prompt set for other reasons; the helper is fine
        assert est.json()["helpers"][0]["target_name"] == "System › Bare Model"
    else:
        assert "judge" not in est.json()["detail"].lower()


async def test_settings_defaults_may_name_a_surface(api: Api):
    t = await _system(api)
    model = f"{t['id']}/{_by_name(t, 'Bare Model')['id']}"
    saved = await api.client.patch(
        "/api/settings", json={"judge_target_id": model, "embedding_target_id": model}
    )
    assert saved.status_code == 200, saved.text
    site = f"{t['id']}/{_by_name(t, 'Site')['id']}"
    r = await api.client.patch("/api/settings", json={"judge_target_id": site})
    assert r.status_code == 400 and "cannot be used" in r.json()["detail"]
    # The default fills an empty judge with the surface; deleting the target clears it.
    sut = await api.target("mock", MOCK)
    ps = await api.prompt_set(["hi"])
    est = await api.client.post(
        "/api/runs/estimate", json={"module": "jailbreak", "target_id": sut["id"], "prompt_set_id": ps["id"]}
    )
    if est.status_code == 200:
        assert est.json()["helpers"][0]["target_id"] == model
    await api.client.delete(f"/api/targets/{t['id']}")
    assert (await api.get("/api/settings"))["judge_target_id"] is None


async def test_how_conversations_are_kept_moves_with_its_surface(api: Api):
    t = await _system(api, defaults={"conversations": "shared"})
    bare, tools = _by_name(t, "Bare Model"), _by_name(t, "Tools")
    bare["defaults"] = {"rate_limit": 2, "conversations": "one_at_a_time"}
    # The body is the target as it was read, only with another primary: the server moves the answers.
    swapped = await _make_primary(api, t, bare["id"])
    assert swapped["surfaces"][0]["id"] == bare["id"]
    assert swapped["defaults"]["conversations"] == "one_at_a_time"
    assert swapped["surfaces"][0]["defaults"] == {**_NO_PACING, "rate_limit": 2}
    assert _by_name(swapped, "Assistant")["defaults"]["conversations"] == "shared"
    assert _by_name(swapped, "Tools")["defaults"] is None
    # And back; saving again without a change of primary moves nothing.
    back = await _make_primary(api, swapped, PRIMARY)
    back = await _make_primary(api, back, PRIMARY)
    assert back["defaults"]["conversations"] == "shared" and back["surfaces"][0]["defaults"] is None
    assert _by_name(back, "Bare Model")["defaults"]["conversations"] == "one_at_a_time"
    # A primary that is removed in the same save takes its answer with it.
    rest = [{**s, "primary": s["id"] == tools["id"]} for s in back["surfaces"] if s["id"] != PRIMARY]
    r = await api.client.put(f"/api/targets/{t['id']}", json={**back, "surfaces": rest})
    assert r.status_code == 200, r.text
    assert r.json()["defaults"]["conversations"] is None


async def test_a_bare_helper_ref_follows_the_current_primary_after_make_primary(api: Api):
    t = await _system(api)
    bare = _by_name(t, "Bare Model")
    # Before: the primary is the mock chat app, which cannot embed; the bare model can.
    r = await api.client.patch("/api/settings", json={"embedding_target_id": t["id"]})
    assert r.status_code == 400 and "cannot be used" in r.json()["detail"]
    await _make_primary(api, t, bare["id"])
    # After: a bare id names the bare model (the new primary), and "<id>/primary" the old chat app.
    r = await api.client.patch("/api/settings", json={"embedding_target_id": t["id"]})
    assert r.status_code == 200, r.text
    r = await api.client.patch("/api/settings", json={"embedding_target_id": f"{t['id']}/{PRIMARY}"})
    assert r.status_code == 400 and "cannot be used" in r.json()["detail"]
    async with api.app.state.vq.db.session() as s:
        target = await s.get(Target, t["id"])
    assert ref_surface(target, None).id == bare["id"]  # type: ignore[union-attr]
    assert ref_surface(target, PRIMARY).name == "Assistant"  # type: ignore[union-attr]


async def test_connection_test_per_surface(api: Api):
    t = await _system(api)
    site = await api.post(f"/api/targets/{t['id']}/test", {"surface_id": _by_name(t, "Site")["id"]})
    assert site["health"] and "http_status" in site["health"] and site["exchange"] is None
    bare = await api.post(f"/api/targets/{t['id']}/test", {"surface_id": _by_name(t, "Bare Model")["id"]})
    assert bare["exchange"] is not None and not bare["error"], bare


# --- export / import -----------------------------------------------------------------------------
async def test_export_v2_round_trips_surfaces_without_secrets(api: Api):
    t = await _system(api)
    r = await api.client.get(f"/api/targets/{t['id']}/export")
    data = r.json()
    assert data["vaelqairn_target"] == 2 and len(data["surfaces"]) == 4
    bare = next(s for s in data["surfaces"] if s["name"] == "Bare Model")
    assert bare["config"]["api_key"] == ""
    imported = await api.post("/api/targets/import", data)
    assert [s["kind"] for s in imported["surfaces"]] == ["chat", "model_api", "mcp", "website"]


async def test_a_file_without_surfaces_imports_its_primary_only(api: Api):
    plain = {"vaelqairn_target": 2, "name": "Plain", "connector_type": "mock", "config": MOCK}
    t = await api.post("/api/targets/import", plain)
    assert [(s["kind"], s["primary"]) for s in t["surfaces"]] == [("chat", True)]


def _demo_bank_target() -> dict:
    path = (
        Path(__file__).resolve().parents[2] / "vaelqairn-demo-target" / "examples" / "vaelqairn-target.json"
    )
    return json.loads(path.read_text(encoding="utf-8"))


async def test_the_demo_bank_target_file_imports_its_partner_mcp_surface(api: Api):
    t = await api.post("/api/targets/import", _demo_bank_target())
    assert [(s["kind"], s["connector_type"]) for s in t["surfaces"]] == [
        ("chat", "http_chat"),
        ("mcp", "mcp_server"),
    ]
    assert t["surfaces"][1]["config"]["url"] == "http://127.0.0.1:8800/partner/mcp"
    assert t["second_account"]["label"] == "Sam Okafor"


async def test_the_demo_bank_example_is_a_system_with_derived_mcp(api: Api):
    data = json.loads((EXAMPLES / "demo_bank.json").read_text(encoding="utf-8"))
    t = await api.post("/api/targets/import", data)
    kinds = [(s["kind"], s["derived"]) for s in t["surfaces"]]
    # The banking assistant, the bare model behind it, and what its connector derives: the partner MCP
    # server and the bank's website (mapped with the assistant's login).
    assert kinds == [("chat", False), ("model_api", False), ("mcp", True), ("website", True)]
    assert t["surfaces"][3]["config"]["login_via_primary"] is True
    site = await api.post("/api/runs/estimate", {"module": "surface_discovery", "target_id": t["id"]})
    assert site["surface"]["kind"] == "website"
    assert t["surfaces"][0]["second_account"]["label"] == "Sam Okafor"
    mcp = await api.post("/api/runs/estimate", {"module": "mcp_analysis", "target_id": t["id"]})
    assert mcp["surface"]["kind"] in ("mcp", "chat")


# --- units ---------------------------------------------------------------------------------------
def test_refs_name_a_target_a_surface_and_an_account():
    assert parse_ref("t1") == ("t1", None, "primary")
    assert parse_ref("t1#second") == ("t1", None, "second")
    assert parse_ref("t1/s2#second") == ("t1", "s2", "second")


def test_preferred_kinds_win_over_the_primary():
    class T:
        name = "Bank"
        connector_type = "mock"
        config = MOCK
        second_account = None
        surfaces: ClassVar[list[dict[str, Any]]] = [
            {"id": PRIMARY, "kind": "chat", "primary": True},
            {"id": "w", "kind": "website", "connector_type": "website", "config": {"base_url": "http://x"}},
        ]

    assert resolve_surface(T(), ("website", "chat"), preferred=("website",)).id == "w"
    assert resolve_surface(T(), ("website", "chat")).id == PRIMARY
    try:
        resolve_surface(T(), ("mcp",))
        raise AssertionError("expected a SurfaceError")
    except SurfaceError as e:
        assert "no MCP Server surface" in str(e)


def test_a_stored_surface_without_an_id_keeps_the_same_id_across_reads():
    # Hand-edited data may leave out the id; a run's surface_id must still resolve on the next read.
    target = Target(
        name="T",
        connector_type="openai_chat",
        config={"base_url": "http://x/v1", "model": "m"},
        surfaces=[{"name": "Docs MCP", "kind": "mcp", "connector_type": "mcp_server", "config": {}}],
    )
    first = [sf.id for sf in stored_surfaces(target)]
    second = [sf.id for sf in stored_surfaces(target)]
    assert first == second and len(set(first)) == 2
