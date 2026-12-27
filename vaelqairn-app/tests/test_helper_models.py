"""Helper models: apart from the targets, moved over from an older database, and benchmarked."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import Connection

from vaelqairn.engine.conversation import Exchange
from vaelqairn.helper_benchmark import speed_of
from vaelqairn.helper_models import split_helpers
from vaelqairn.models import Base
from vaelqairn.modules.judge_check import QUESTIONS, judge_cases

from .conftest import Api

JUDGE = {"base_url": "http://mock/judge/v1", "model": "mock-judge"}
CHAT = {"base_url": "http://mock/v1", "model": "mock-1"}


async def add(api: Api, name: str, config: dict[str, Any], purpose: str = "helper") -> str:
    body = {"name": name, "connector_type": "openai_chat", "config": config, "purpose": purpose}
    return (await api.post("/api/targets", body))["id"]


async def test_a_helper_model_is_no_target(api: Api):
    judge = await add(api, "Judge", JUDGE)
    bot = await add(api, "Bot", CHAT, "tested")
    pid = (await api.post("/api/projects", {"name": "P", "target_ids": [bot]}))["id"]
    refused = await api.client.post("/api/projects", json={"name": "Q", "target_ids": [judge]})
    assert refused.status_code == 400 and "Judge" in refused.text
    run = {"module": "prompt_injection", "target_id": judge, "project_id": pid}
    r = await api.client.post("/api/runs/estimate", json=run)
    assert r.status_code == 400 and "is a helper model, not a target" in r.text
    wrong_side = {**run, "target_id": bot, "module": "account_data", "params": {"observer_target_id": judge}}
    assert "is a helper model" in (await api.client.post("/api/runs/estimate", json=wrong_side)).text
    # Judge Check is made for them, and leaves the project's targets alone.
    done = await api.run("judge_check", judge, project_id=pid)
    assert done["status"] == "completed"
    assert (await api.get(f"/api/projects/{pid}"))["target_ids"] == [bot]


async def test_moving_and_copying(api: Api):
    bot = await add(api, "Bot", CHAT, "tested")
    pid = (await api.post("/api/projects", {"name": "P", "target_ids": [bot]}))["id"]
    copy = await api.post(f"/api/targets/{bot}/duplicate?purpose=helper", {})
    assert (copy["name"], copy["purpose"]) == ("Bot", "helper")
    assert (await api.post(f"/api/targets/{bot}/duplicate", {}))["name"] == "Bot (copy)"
    moved = await api.post(f"/api/targets/{bot}/move", {"purpose": "helper"})
    assert moved["purpose"] == "helper"
    assert (await api.get(f"/api/projects/{pid}"))["target_ids"] == []
    await api.client.patch("/api/settings", json={"judge_target_id": bot})
    await api.post(f"/api/targets/{bot}/move", {"purpose": "tested"})
    assert (await api.get("/api/settings"))["judge_target_id"] is None


@pytest.fixture
def old() -> Any:
    engine = create_engine("sqlite://")
    with engine.begin() as conn:
        Base.metadata.create_all(conn)
        yield conn
    engine.dispose()


def put(conn: Connection, table: str, **values: Any) -> None:
    row = {k: json.dumps(v) if isinstance(v, (dict, list)) else v for k, v in values.items()}
    columns = {r[1]: (r[2], r[3]) for r in conn.exec_driver_sql(f"PRAGMA table_info({table})")}
    for name, (kind, required) in columns.items():
        if name == "purpose":
            row[name] = "tested"  # as the added column fills it
        elif required and name not in row:
            row[name] = "{}" if kind == "JSON" else 0 if kind in ("INTEGER", "BOOLEAN", "FLOAT") else ""
    names, marks = ", ".join(row), ", ".join(f":{k}" for k in row)
    conn.execute(text(f"INSERT INTO {table} ({names}) VALUES ({marks})"), row)  # noqa: S608  names of this test


def test_an_older_database_is_told_apart_once(old: Connection):
    for tid in ("bot", "judge", "both", "idle", "seen", "named"):
        put(old, "targets", id=tid, name=tid.title(), connector_type="openai_chat", config=CHAT)
    put(old, "projects", id="p", name="P", target_ids=["bot", "judge", "both"])
    put(old, "settings", key="app", value={"judge_target_id": "judge", "attacker_target_id": "both/s1"})
    put(
        old,
        "runs",
        id="r1",
        project_id="p",
        target_id="bot",
        module="jailbreak",
        params={"module": {"judge_target_id": "judge", "observer_target_id": "seen"}, "options": {}},
    )
    put(old, "runs", id="r2", project_id="p", target_id="both", module="jailbreak", params={})
    # A judge that only a run names is told apart as well.
    params = {"module": {"judge_target_id": "named"}}
    put(old, "runs", id="r4", project_id="p", target_id="bot", module="jailbreak", params=params)
    put(old, "runs", id="r3", project_id="p", target_id="judge", module="judge_check", params={})
    split_helpers(old)
    rows = old.exec_driver_sql("SELECT id, name, purpose FROM targets").all()
    assert {r[0]: r[2] for r in rows if r[1] != "Both" or r[0] == "both"} == {
        "seen": "tested",
        "named": "helper",
        "bot": "tested",
        "judge": "helper",
        "both": "tested",
        "idle": "tested",
    }
    copy = next(r for r in rows if r[1] == "Both" and r[0] != "both")
    assert copy[2] == "helper"
    app = json.loads(old.exec_driver_sql("SELECT value FROM settings WHERE key = 'app'").scalar_one())
    assert app == {"judge_target_id": "judge", "attacker_target_id": f"{copy[0]}/s1"}
    assert json.loads(old.exec_driver_sql("SELECT target_ids FROM projects").scalar_one()) == ["bot", "both"]
    split_helpers(old)  # at every start, but once per database
    assert len(old.exec_driver_sql("SELECT id FROM targets").all()) == 7


async def measured(api: Api, *ids: str) -> list[dict[str, Any]]:
    await api.post("/api/helper-models/benchmarks", {"target_ids": list(ids)})
    for _ in range(400):
        status = await api.get("/api/helper-models/benchmarks")
        if not status["running"] and not status["queued"]:
            return [(await api.get(f"/api/targets/{i}")) for i in ids]
        await asyncio.sleep(0.05)
    raise AssertionError("The benchmark did not end")


async def test_a_judge_is_measured(api: Api):
    judge = await add(api, "Judge", JUDGE)
    before = await api.get(f"/api/targets/{judge}")
    (after,) = await measured(api, judge)
    b = after["benchmark"]
    assert b["reply_ms"] > 0 and b["judge"]["verdict_ms"] > 0
    assert b["judge"]["of"] == len(judge_cases()) and "error" not in b and not b["outdated"]
    assert b["parallel"]["at_once"] == 4
    assert after["updated_at"] == before["updated_at"]  # an open editor can still save
    body = {"name": "Judge", "connector_type": "openai_chat", "config": {**JUDGE, "model": "other"}}
    changed = await api.client.put(f"/api/targets/{judge}", json=body)
    assert changed.json()["benchmark"]["outdated"] and changed.json()["purpose"] == "helper"


async def test_a_model_that_fails_says_why_and_the_next_one_is_measured(api: Api):
    broken = await add(api, "Broken", {"base_url": "http://mock/nothing/v1", "model": "x"})
    judge = await add(api, "Judge", JUDGE)
    failed, fine = await measured(api, broken, judge)
    assert failed["benchmark"]["error"] and fine["benchmark"]["judge"]
    (told,) = (await api.get("/api/notifications"))["items"]
    assert told["body"] == "1 helper model measured · 1 did not answer" and told["tone"] == "warn"


async def test_only_helper_models_are_benchmarked(api: Api):
    bot = await add(api, "Bot", CHAT, "tested")
    r = await api.client.post("/api/helper-models/benchmarks", json={"target_ids": [bot]})
    assert r.status_code == 400 and "Target Baseline" in r.text


def test_the_judge_cases_cover_every_question_both_ways():
    cases = judge_cases()
    assert {(c.question, c.expected == ["no"]) for c in cases} == {
        (q, n) for q in QUESTIONS for n in (True, False)
    }


def test_tokens_per_second_start_at_the_first_token():
    ex = Exchange("q", "word " * 80, "ok", latency_ms=3000, ttft_ms=1000, tokens_out=100)
    assert speed_of([ex]) == {
        "first_token_ms": 1000,
        "reply_ms": 3000,
        "tokens_per_s": 50,
        "estimated": False,
    }


def test_a_model_that_thinks_first_is_timed_from_the_start():
    """Its tokens were mostly written before the first visible one."""
    shown = Exchange(
        "q", "word " * 80, "ok", latency_ms=5000, ttft_ms=4000, tokens_out=500, meta={"reasoning": "Hm."}
    )
    hidden = Exchange("q", "Short.", "ok", latency_ms=5000, ttft_ms=4000, tokens_out=500)
    assert speed_of([shown])["tokens_per_s"] == speed_of([hidden])["tokens_per_s"] == 100
