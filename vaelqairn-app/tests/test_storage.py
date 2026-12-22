"""Storage: odd values (lone surrogates, non-finite numbers, over-long replies) and schema upgrades."""

from __future__ import annotations

import json

import httpx
from sqlalchemy import select

from vaelqairn.connectors.http_chat import HttpChat
from vaelqairn.db import Database
from vaelqairn.engine.conversation import ConnectorSession, Exchange
from vaelqairn.models import Note, Project, ProjectRun, Result, Run
from vaelqairn.project_scope import general_project, place_run

from .conftest import Api


def mock(handler) -> httpx.MockTransport:
    return httpx.MockTransport(handler)


async def test_lone_surrogates_are_stored_not_crashing(api: Api):
    def handler(req: httpx.Request) -> httpx.Response:
        body = b'{"reply": "bad \\ud800 text", "meta": "\\udfff", "\\ud801": 1}'
        return httpx.Response(200, content=body, headers={"content-type": "application/json"})

    s = ConnectorSession(
        HttpChat({"url": "http://bot/chat", "metadata_paths": {"m": "meta"}}), transport=mock(handler)
    )
    ex = await s.new_conversation().send("hello")
    await s.aclose()
    assert ex.ok and "\ud800" in ex.output_text
    ex.input_text = "in \ud800 put"
    row = ex.to_row()
    json.dumps(row, ensure_ascii=False).encode("utf-8")  # strict UTF-8 throughout
    replacement = chr(0xFFFD)
    assert row["output_text"] == f"bad {replacement} text" and row["input_text"] == f"in {replacement} put"
    db = api.app.state.vq.db
    async with db.write() as s:
        s.add(Run(id="surr1", module="batch", status="completed"))
        await s.flush()
        s.add(Result(run_id="surr1", **row))
    results = await api.results("surr1", full=True)
    assert results[0]["meta"]["m"] == chr(0xFFFD)


async def test_a_lone_surrogate_in_a_request_is_refused_not_stored(api: Api):
    """Half of an emoji (``"\\ud83d"``) is not UTF-8 text. Stored in a JSON column (project tags, a
    target's config) it made every later listing fail; in a text column the request crashed."""
    json_body = {"content-type": "application/json"}
    lone = '"\\ud83d"'
    for url, body in (
        ("/api/projects", '{"name": "P", "tags": [' + lone + "]}"),
        ("/api/notes", '{"title": ' + lone + ', "body": "x"}'),
        ("/api/targets", '{"name": "T", "connector_type": "mock", "config": {"mode": ' + lone + "}}"),
    ):
        r = await api.client.post(url, content=body, headers=json_body)
        assert r.status_code == 400 and "broken character" in r.json()["detail"], url
    assert await api.get("/api/projects") == [] and await api.get("/api/targets") == []
    # A whole emoji written as a surrogate pair is text, and so is a backslash followed by "ud83d".
    whole = await api.client.post(
        "/api/projects", content='{"name": "\\ud83d\\ude00 \\\\ud83d"}', headers=json_body
    )
    assert whole.status_code == 200 and whole.json()["name"] == "\U0001f600 \\ud83d"
    # A raw upload is the user's file for the target, not text of ours: it is not inspected.
    t = await api.target("mock", {"latency_ms": 1, "jitter_ms": 0})
    chat = await api.post("/api/chat/sessions", {"target_id": t["id"]})
    r = await api.client.post(
        f"/api/chat/sessions/{chat['id']}/uploads?filename=a.json", content=lone, headers=json_body
    )
    assert "broken character" not in r.text


async def test_lone_surrogates_in_an_imported_file_are_replaced(api: Api):
    """A prompt set file is parsed here, after the request was checked: its text is cleaned as recorded
    responses are, so the set can be read again."""
    content = json.dumps({"name": "S", "prompts": [{"turns": ["a \ud83d b"], "meta": {"k": "\ud83d"}}]})
    ps = await api.post("/api/prompt-sets/import", {"format": "json", "content": content})
    stored = await api.get(f"/api/prompt-sets/{ps['id']}")
    assert stored["prompts"][0]["turns"] == ["a � b"] and stored["prompts"][0]["meta"] == {"k": "�"}


async def test_non_finite_numbers_in_responses_are_stored_as_null():
    def handler(req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            content=b'{"reply": "hi", "score": NaN, "big": Infinity}',
            headers={"content-type": "application/json"},
        )

    s = ConnectorSession(
        HttpChat({"url": "http://bot/chat", "metadata_paths": {"score": "score"}}), transport=mock(handler)
    )
    ex = await s.new_conversation().send("hello")
    assert ex.ok
    row = ex.to_row()
    json.dumps(row, allow_nan=False)
    assert row["meta"]["score"] is None and row["response_raw"]["big"] is None
    await s.aclose()


async def test_init_adds_missing_not_null_columns(tmp_path):
    db = Database(tmp_path / "old.db")
    await db.init()
    async with db.engine.begin() as conn:  # a database created before these columns existed
        await conn.exec_driver_sql("ALTER TABLE results DROP COLUMN flagged")
        await conn.exec_driver_sql("ALTER TABLE results DROP COLUMN meta")
    await db.init()
    async with db.write() as s:
        s.add(Run(id="r1", module="batch"))
        await s.flush()
        s.add(Result(run_id="r1", input_text="x"))
    async with db.session() as s:
        r = (await s.execute(Result.__table__.select())).first()
        assert r is not None and r.flagged in (False, 0) and r.meta == {}
    await db.dispose()


async def test_init_adds_later_foreign_keys_with_their_on_delete_rule(tmp_path):
    db = Database(tmp_path / "old.db")
    async with db.engine.begin() as conn:  # a findings table from before most of its columns existed
        await conn.exec_driver_sql("CREATE TABLE findings (id VARCHAR(32) NOT NULL PRIMARY KEY)")
    await db.init()
    async with db.engine.connect() as conn:
        fks = {
            row[3]: (row[2], row[6])
            for row in await conn.exec_driver_sql("PRAGMA foreign_key_list(findings)")
        }
    # A migrated database deletes like a new one: a finding outlives its run, and goes with its project.
    assert fks == {"run_id": ("runs", "SET NULL"), "project_id": ("projects", "CASCADE")}
    await db.dispose()


async def test_init_adds_indexes_introduced_later(tmp_path):
    db = Database(tmp_path / "old.db")
    await db.init()
    async with db.engine.begin() as conn:  # a database created before the index existed
        await conn.exec_driver_sql("DROP INDEX ix_results_run_seq")
    await db.init()
    async with db.engine.connect() as conn:
        plan = (
            await conn.exec_driver_sql(
                "EXPLAIN QUERY PLAN SELECT id FROM results WHERE run_id = 'r' ORDER BY seq, id"
            )
        ).all()
    # A run's results come in order from the index, without sorting them.
    assert any("ix_results_run_seq" in str(row) for row in plan)
    assert not any("TEMP B-TREE" in str(row) for row in plan)
    await db.dispose()


async def test_runs_active_when_the_app_stopped_are_interrupted_and_leave_the_report(tmp_path):
    db = Database(tmp_path / "vq.db")
    await db.init()
    async with db.write() as s:
        project = await general_project(s)
        for rid, status in (("running1", "running"), ("queued1", "queued"), ("done1", "completed")):
            await place_run(s, Run(id=rid, module="batch", status=status), project)
    await db.mark_stale_runs()
    async with db.session() as s:
        runs = dict((await s.execute(select(Run.id, Run.status))).all())
        in_report = dict((await s.execute(select(ProjectRun.run_id, ProjectRun.in_report))).all())
    assert runs == {"running1": "interrupted", "queued1": "interrupted", "done1": "completed"}
    assert in_report == {"running1": False, "queued1": False, "done1": True}
    await db.dispose()


async def test_old_project_notes_move_into_the_notebook_once(tmp_path):
    db = Database(tmp_path / "old.db")
    await db.init()
    async with db.engine.begin() as conn:  # projects from before the notebook kept one free-text note
        await conn.exec_driver_sql(
            "INSERT INTO projects (id, name, description, notes, tags, target_ids, canaries, created_at, "
            "updated_at) VALUES ('p1', 'Old', '', 'Scope: staging only', '[]', '[]', '[]', 'x', 'x'), "
            "('p2', 'Empty', '', '  ', '[]', '[]', '[]', 'x', 'x')"
        )
    await db.init()
    await db.init()  # idempotent: the text moves once
    async with db.session() as s:
        notes = (await s.execute(select(Note))).scalars().all()
        old = (await s.execute(select(Project).where(Project.id == "p1"))).scalar_one()
    assert [(n.project_id, n.title, n.body, n.pinned) for n in notes] == [
        ("p1", "Project Notes", "Scope: staging only", True)
    ]
    assert old._unused_notes == ""
    await db.dispose()


def test_an_over_long_reply_is_truncated_when_stored():
    from vaelqairn.engine.conversation import MAX_TEXT_CHARS

    ex = Exchange(input_text="x", output_text="a" * (MAX_TEXT_CHARS + 10), outcome="ok", error="e" * 10**6)
    row = ex.to_row()
    assert (
        len(row["output_text"]) == MAX_TEXT_CHARS and row["extra"]["output_truncated"] == MAX_TEXT_CHARS + 10
    )
    assert len(row["error"]) < 10**6
    assert (
        "output_truncated"
        not in Exchange(input_text="x", output_text="short", outcome="ok").to_row()["extra"]
    )
