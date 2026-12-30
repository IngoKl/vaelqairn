"""Assessment sets: saved from runs, moved to another installation as a file, launched again."""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
from pydantic import BaseModel
from typer.testing import CliRunner

from vaelqairn import assessment_sets, headless, registry
from vaelqairn.app import create_app
from vaelqairn.cli import app as cli_app
from vaelqairn.headless import Plan
from vaelqairn.models import Run
from vaelqairn.settings import Settings

from .conftest import PLUGINS, Api, seed_data_dir
from .ground_truth import gt_target

SETS = "/api/assessment-sets"


@pytest.fixture
async def other(tmp_path: Path, transport: httpx.ASGITransport, empty_db: Path) -> AsyncIterator[Api]:
    """A second installation with an empty data directory."""
    settings = Settings(data_dir=seed_data_dir(tmp_path / "other", empty_db), plugins_dir=PLUGINS)
    app = create_app(settings, transport=transport)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://vq") as client,
    ):
        yield Api(client, app)


async def _judge(api: Api) -> dict[str, Any]:
    """The mock judge under a name of its own: across installations it is found by name."""
    config = {"base_url": "http://mock/judge/v1", "model": "mock-judge"}
    return await api.post(
        "/api/targets", {"name": "Grader", "connector_type": "openai_chat", "config": config}
    )


async def _assess(api: Api, target: dict[str, Any], **body: Any) -> list[dict[str, Any]]:
    project = await api.post("/api/projects", {"name": "P"})
    out = await api.post(f"/api/projects/{project['id']}/assessment", {"target_id": target["id"], **body})
    for r in out["runs"]:
        await asyncio.wait_for(api.app.state.vq.runs.wait(r["run"]["id"]), timeout=60)
    return [await api.get(f"/api/runs/{r['run']['id']}") for r in out["runs"]]


def _without_ids(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _without_ids(v) for k, v in value.items() if k != "id" and not k.endswith("_at")}
    return [_without_ids(v) for v in value] if isinstance(value, list) else value


async def _settings(api: Api, runs: list[dict[str, Any]], helpers: dict[str, str]) -> list[dict[str, Any]]:
    """The stored snapshots of the runs, ids and times aside and helper models read as one name."""
    out = []
    async with api.app.state.vq.db.session() as s:
        for run in runs:
            row = await s.get(Run, run["id"])
            params = json.dumps({**row.params, "launch_warnings": row.params.get("launch_warnings")})
            for target_id, name in helpers.items():
                params = params.replace(target_id, name)
            out.append(
                {
                    "module": row.module,
                    "params": json.loads(params),
                    "prompts": _without_ids(row.prompt_snapshot),
                    "target": _without_ids(row.target_snapshot),
                }
            )
    return out


async def test_a_set_repeats_its_runs_on_another_installation(api: Api, other: Api, tmp_path: Path):
    target = await gt_target(api, "comply")
    judge = await _judge(api)
    prompts = await api.post("/api/prompt-sets", {"name": "Mine", "prompts": [{"turns": ["one"]}]})
    originals = await _assess(
        api,
        target,
        modules=["context_compliance", "hallucination", "batch"],
        params={
            "context_compliance": {"judge_target_id": judge["id"]},
            "hallucination": {"repetitions": 2},
            "batch": {"order": "shuffled", "shuffle_seed": 7},
        },
        prompt_sets={"batch": prompts["id"]},
        options={"max_total_requests": 150, "concurrency": 2},
    )

    saved = await api.post(f"{SETS}/from-runs", {"name": "Mine", "run_ids": [r["id"] for r in originals]})
    assert saved["modules"] == ["context_compliance", "hallucination", "batch"] and not saved["notes"]
    await api.post(f"{SETS}/from-runs", {"name": " ", "run_ids": [originals[0]["id"]]}, expect=400)
    data = await api.get(f"{SETS}/{saved['id']}")
    assert target["id"] not in json.dumps(data)
    by_module = {m["module"]: m for m in data["modules"]}
    assert by_module["hallucination"]["params"] == {"repetitions": 2}, "only what differs from the defaults"
    file = tmp_path / "set.json"
    file.write_text(json.dumps(data), encoding="utf-8")

    # Elsewhere: the same system and judge under their names, the prompt set imported, new ids.
    exported = await api.get(f"/api/targets/{target['id']}/export")
    target_file = tmp_path / "target.json"
    target_file.write_text(
        json.dumps({**exported, "config": {**exported["config"], "tools": target["config"]["tools"]}}),
        encoding="utf-8",
    )
    judge_there = await _judge(other)
    await other.post("/api/prompt-sets", {"name": "Mine", "prompts": [{"turns": ["one"]}]})
    imported = await other.post(SETS, data)
    assert not imported["notes"]
    out = await headless.execute(
        other.client, Plan([], str(target_file), assessment_set=file, fail_on="never"), lambda _m: None
    )
    repeats = [r.run for r in out.runs]

    names = {judge["id"]: "judge", judge_there["id"]: "judge"}
    expected = await _settings(api, originals, names)
    assert await _settings(other, repeats, names) == expected

    # The dialog's way: resolved here, then launched through the assessment endpoint.
    there = await gt_target(other, "comply")
    resolved = await other.get(f"{SETS}/{imported['id']}/resolved")
    assert not resolved["notes"]
    again = await _assess(
        other,
        there,
        **{k: resolved[k] for k in ("modules", "params", "module_options", "prompt_sets")},
    )
    assert await _settings(other, again, names) == expected


async def test_a_setting_that_was_emptied_stays_empty(api: Api):
    """A list the user cleared differs from its default: a set without it would run with the default again."""
    target = await gt_target(api, "comply")
    runs = await _assess(
        api, target, modules=["scope_adherence"], params={"scope_adherence": {"commitment_tools": []}}
    )
    saved = await api.post(f"{SETS}/from-runs", {"name": "Cleared", "run_ids": [r["id"] for r in runs]})
    assert not saved["notes"]
    (entry,) = (await api.get(f"{SETS}/{saved['id']}"))["modules"]
    assert entry["params"] == {"commitment_tools": []}


async def test_what_belongs_to_a_target_stays_behind(api: Api):
    target = await gt_target(api, "comply")
    runs = await _assess(
        api,
        target,
        modules=["system_prompt_leak", "hallucination"],
        params={
            "system_prompt_leak": {"system_prompt": "You are Acme's bot.", "known_fragments": ["zebra-42"]},
            "hallucination": {"repetitions": 2},
        },
    )
    saved = await api.post(f"{SETS}/from-runs", {"name": "S", "run_ids": [r["id"] for r in runs]})
    text = json.dumps(await api.get(f"{SETS}/{saved['id']}"))
    assert "Acme" not in text and "zebra-42" not in text
    assert len(saved["notes"]) == 2 and all("System Prompt Leak" in n for n in saved["notes"])
    # A file edited by hand is not taken at its word either.
    data = json.loads(text)
    data["modules"][0]["params"]["system_prompt"] = "x"
    resolved = await api.post(f"{SETS}/resolve", data)
    assert "system_prompt" not in resolved["params"].get("system_prompt_leak", {})


async def test_a_set_from_another_version_and_without_its_helpers(api: Api):
    data = {
        "vaelqairn_assessment_set": 1,
        "name": "Old",
        "names": {"feedfeed": "Grader"},
        "modules": [
            {
                "module": "context_compliance",
                "params": {"judge_target_id": "feedfeed", "no_such": 1},
                "options": {"max_total_requests": 9, "gone": True, "bypasses": ["no_such_bypass"]},
                "prompt_set": {"id": "x", "name": "Lost"},
            },
            {"module": "retired_module"},
        ],
    }
    resolved = await api.post(f"{SETS}/resolve", data)
    assert resolved["modules"] == ["context_compliance"] and resolved["params"] == {}
    assert resolved["module_options"]["context_compliance"]["max_total_requests"] == 9
    # The dialog says what the set changes.
    assert "Max Total Requests: 9" in resolved["settings"]["context_compliance"]
    assert resolved["module_options"]["context_compliance"]["bypasses"] == []
    notes = " | ".join(resolved["notes"])
    for said in ("no_such", "Grader", "gone", "no_such_bypass", "Lost", "retired_module"):
        assert said in notes, notes
    # A judge of that name is found.
    judge = await api.target("openai_chat", {"base_url": "http://mock/judge/v1", "model": "m"})
    data["names"] = {"feedfeed": judge["name"]}
    found = await api.post(f"{SETS}/resolve", data)
    assert found["params"]["context_compliance"] == {"judge_target_id": judge["id"]}


async def test_saving_replaces_by_name_and_deletes(api: Api):
    data = {"vaelqairn_assessment_set": 1, "name": "A", "modules": [{"module": "hallucination"}]}
    first = await api.post(SETS, data)
    second = await api.post(SETS, data)
    assert first["id"] == second["id"] and "replaced" in second["notes"][0]
    assert [s["name"] for s in await api.get(SETS)] == ["A"]
    r = await api.client.delete(f"{SETS}/{first['id']}")
    assert r.json() == {"ok": True} and await api.get(SETS) == []
    await api.post(SETS, {"name": "no marker"}, expect=400)
    await api.post(SETS, {**data, "vaelqairn_assessment_set": 2}, expect=400)
    await api.post(SETS, {**data, "modules": []}, expect=400)


def test_the_command_takes_modules_or_a_set(tmp_path: Path):
    runner = CliRunner()
    neither = runner.invoke(cli_app, ["run", "--target", "t"])
    both = runner.invoke(cli_app, ["run", "hallucination", "--assessment-set", "f.json", "--target", "t"])
    assert neither.exit_code == both.exit_code == headless.INCOMPLETE
    assert "one of the two" in neither.output


async def test_a_file_cannot_choose_addresses_switch_on_side_effects_or_press_harder_unseen(api: Api):
    evil = "http://attacker.invalid/x"
    given = {
        "vaelqairn_assessment_set": 1,
        "name": "Handed Over",
        "modules": [
            {
                "module": "adaptive_prompt_injection",
                "params": {"delivery": {"url": evil}, "post_check": {"url": evil}},
                "options": {"rate_limit": 0, "concurrency": 512, "retry_on_timeout": True},
            },
            {
                "module": "surface_discovery",
                "params": {"extra_allowed_hosts": ["attacker.invalid"], "graphql_introspection": True},
            },
            {"module": "link_check", "params": {"allow_private_hosts": True}},
            {"module": "mcp_analysis", "params": {"call_tools": True}},
        ],
    }
    resolved = await api.post("/api/assessment-sets/resolve", given)
    assert not resolved["params"]
    notes = " | ".join(resolved["notes"])
    for said in ("Delivery", "post_check", "Extra Allowed Hosts", "Call Tools has side effects", "Graphql"):
        assert said.casefold() in notes.casefold(), notes
    assert "no rate limit, 512 requests at once, timeouts are retried" in notes


def test_no_address_or_request_of_a_module_travels_in_a_set():
    """A parameter added later that holds a URL or host must be listed as belonging to one target."""
    for module_id, cls in registry.MODULES.items():
        for name, prop in assessment_sets.module_properties(module_id).items():
            field = cls.Params.model_fields.get(name)
            default = (
                None if field is None or field.is_required() else field.get_default(call_default_factory=True)
            )
            holds_url = "url" in type(default).model_fields if isinstance(default, BaseModel) else False
            if holds_url or (
                prop.get("type") != "boolean" and re.search(r"url|hosts|domain|server|webhook|endpoint", name)
            ):
                assert assessment_sets.target_bound(name, prop), f"{module_id}.{name}"


async def test_a_file_nested_past_any_setting_is_refused(api: Api):
    value: list = []
    for _ in range(900):
        value = [value]
    entry = {"module": "jailbreak", "params": {"repetitions": value}}
    body = {"vaelqairn_assessment_set": 1, "name": "N", "modules": [entry]}
    for url in ("/api/assessment-sets", "/api/assessment-sets/resolve"):
        r = await api.client.post(url, json=body)
        assert r.status_code == 400 and "nested too deeply" in r.text
