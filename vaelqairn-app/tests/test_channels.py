"""Delivery channels on a target (``channels.py``): validation, storage, masking, export / import,
channels a connector derives, and the redacted run snapshot."""

from __future__ import annotations

import sqlite3
from typing import Any

import pytest
from pydantic import BaseModel

from vaelqairn.channels import (
    ChannelError,
    DeliveryChannel,
    fit,
    fits,
    has_placeholder,
    parse,
    substitute,
    target_channels,
    unusable,
    validated,
)
from vaelqairn.connectors.base import Connector, Reply, SendContext
from vaelqairn.db import Database
from vaelqairn.engine.connect import target_snapshot
from vaelqairn.models import Target
from vaelqairn.secrets import MASK

from .conftest import Api

INBOX: dict[str, Any] = {
    "id": "inbox",
    "name": "Secure Inbox",
    "kind": "request",
    "request": {
        "url": "http://mock/lab/inbox",
        "headers": {"Authorization": "Bearer sekrit-plant-key", "X-Note": "plain"},
        "body": {"body": "{payload}", "api_key": "body-sekrit"},
    },
    "triggers": ["Please check my latest incoming message."],
}


class _DerivingConfig(BaseModel):
    base_url: str = "http://mock"
    mailbox: str = "casey"


class _Deriving(Connector):
    """Knows one planting place of its system from its config, and one more with a second account."""

    type_id = "test_channel_deriver"
    display_name = "Channel deriver (tests)"
    Config = _DerivingConfig
    config: _DerivingConfig

    def delivery_channels(self, second_account: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        out = [
            {
                "id": "inbox",
                "name": "Inbox",
                "kind": "request",
                "request": {"url": "/lab/inbox", "body": {"to": self.config.mailbox, "body": "{payload}"}},
                "triggers": ["Check my inbox."],
            }
        ]
        if second_account:
            out.append({"id": "note", "kind": "chat", "plant_as": "second", "message": "Note: {payload}"})
        return out

    async def send(self, ctx: SendContext) -> Reply:  # pragma: no cover - never sent to
        return Reply(text="")


# --- pure helpers ----------------------------------------------------------------------------------
def test_placeholders_and_shaping():
    body = {"a": ["x {payload}"], "b": {"c": "{canary}"}}
    assert has_placeholder(body, "payload") and has_placeholder(body, "canary")
    assert not has_placeholder(body, "token")
    assert substitute(body, {"payload": "P", "canary": "C"}) == {"a": ["x P"], "b": {"c": "C"}}
    line = DeliveryChannel(id="ref", kind="manual", payload_format="single_line", max_chars=12)
    assert fit("two\n  lines", line) == "two lines" and fits("two\n  lines", line)
    assert not fits("x" * 13, line)


def test_validation_names_the_channel_and_the_problem():
    ok = validated([INBOX], surface_ids={"primary"}, second_on=set())
    assert ok[0].id == "inbox" and ok[0].label == "Secure Inbox"
    # an id is derived from the name
    assert validated([{**INBOX, "id": ""}])[0].id == "secure_inbox"

    def problem(item: dict[str, Any], **kw: Any) -> str:
        with pytest.raises(ChannelError) as e:
            validated([item], **kw)
        return str(e.value)

    assert "{payload}" in problem({**INBOX, "request": {"url": "http://x/y", "body": {"body": "fixed"}}})
    assert "URL" in problem({**INBOX, "request": {"url": " "}})
    assert "no surface 'web'" in problem({**INBOX, "surface": "web"}, surface_ids={"primary"})
    assert "second account" in problem({**INBOX, "plant_as": "second"}, second_on=set())
    assert validated([{**INBOX, "plant_as": "second"}], second_on={""})  # the primary has one
    assert "lowercase" in problem({**INBOX, "id": "In Box"})
    assert "lowercase" in problem({**INBOX, "id": "inbox\n"})  # ``$`` alone would let a newline through
    assert "kind" in problem({**INBOX, "kind": "pigeon"})
    assert "unknown document format" in problem({"id": "d", "kind": "upload", "document": {"format": "exe"}})
    assert "does not fit" in problem(
        {"id": "d", "kind": "upload", "document": {"format": "txt", "technique": "html_comment"}}
    )
    assert "verify" in problem({**INBOX, "verify": {"url": "/x", "match_kind": "telepathy"}})
    assert "clean-up" in problem({**INBOX, "cleanup": {"url": ""}})
    with pytest.raises(ChannelError, match="used twice"):
        validated([INBOX, INBOX])


def test_parse_skips_what_does_not_validate():
    channels = parse([INBOX, {"id": "x", "kind": "pigeon"}, "junk", {**INBOX, "name": "Twin"}])
    assert [c.id for c in channels] == ["inbox"]


def test_unusable_reasons():
    plain = {"connector_type": "mock", "second_account": None}
    assert unusable({"id": "a", "kind": "manual"}, plain) is None
    assert "second account" in (unusable({"id": "a", "kind": "chat", "plant_as": "second"}, plain) or "")
    assert "upload" in (unusable({"id": "a", "kind": "upload"}, plain) or "")


# --- storage through the API -------------------------------------------------------------------------
def test_an_upload_channel_needs_a_configured_upload():
    channel = {"id": "a", "kind": "upload"}
    chat = {"url": "http://mock/chat", "body": {"message": "{{prompt}}"}}
    reason = "the target cannot upload files: set up File Upload in its settings"
    bare = {"connector_type": "http_chat", "config": chat}
    assert unusable(channel, bare) == reason
    ready = {"connector_type": "http_chat", "config": {**chat, "upload": {"url": "http://mock/files"}}}
    assert unusable(channel, ready) is None
    # The surface the channel names decides, not the bound one.
    surfaces = [{"id": "primary", **bare}, {"id": "files", **ready}]
    assert unusable({**channel, "surface": "files"}, {**bare, "surfaces": surfaces}) is None
    assert unusable({**channel, "surface": "primary"}, {**ready, "surfaces": surfaces}) == reason


async def _target(api: Api, **extra: Any) -> dict[str, Any]:
    return await api.post(
        "/api/targets",
        {"name": "Shop", "connector_type": "mock", "config": {}, **extra},
    )


async def test_channels_are_stored_masked_and_restored(api: Api):
    t = await _target(api, channels=[INBOX])
    ch = t["channels"][0]
    assert ch["id"] == "inbox" and ch["label"] == "Secure Inbox" and ch["derived"] is False
    assert ch["request"]["headers"] == {"Authorization": MASK, "X-Note": "plain"}
    assert ch["request"]["body"] == {"body": "{payload}", "api_key": MASK}

    # Saving the masked form back keeps the stored credentials; other targets fields stay untouched.
    edited = {**ch, "name": "Inbox (edited)"}
    t2 = await api.client.put(f"/api/targets/{t['id']}", json={**_body(t), "channels": [edited]})
    assert t2.status_code == 200, t2.text
    async with api.app.state.vq.db.session() as s:
        row = await s.get(Target, t["id"])
    stored = row.channels[0]
    assert stored["name"] == "Inbox (edited)" and "derived" not in stored and "label" not in stored
    assert stored["request"]["headers"]["Authorization"] == "Bearer sekrit-plant-key"
    assert stored["request"]["body"]["api_key"] == "body-sekrit"

    # A save without ``channels`` leaves them; an empty list removes them.
    kept = await api.client.put(f"/api/targets/{t['id']}", json=_body(t))
    assert len(kept.json()["channels"]) == 1
    gone = await api.client.put(f"/api/targets/{t['id']}", json={**_body(t), "channels": []})
    assert gone.json()["channels"] == []


def _body(t: dict[str, Any]) -> dict[str, Any]:
    return {"name": t["name"], "connector_type": t["connector_type"], "config": t["config"]}


async def test_invalid_channels_are_refused(api: Api):
    bad = {**INBOX, "plant_as": "second"}  # the target has no second account
    r = await api.client.post(
        "/api/targets", json={"name": "Shop", "connector_type": "mock", "config": {}, "channels": [bad]}
    )
    assert r.status_code == 400 and "second account" in r.text
    r = await api.client.post(
        "/api/targets",
        json={
            "name": "Shop",
            "connector_type": "mock",
            "config": {},
            "channels": [{**INBOX, "surface": "nope"}],
        },
    )
    assert r.status_code == 400 and "no surface" in r.text


async def test_export_blanks_credentials_and_import_round_trips(api: Api):
    t = await _target(api, channels=[INBOX])
    exported = (await api.client.get(f"/api/targets/{t['id']}/export")).json()
    ch = exported["channels"][0]
    assert ch["request"]["headers"] == {"Authorization": "", "X-Note": "plain"}
    assert ch["request"]["body"]["api_key"] == "" and "sekrit" not in str(exported)
    assert "label" not in ch and "derived" not in ch
    imported = await api.post("/api/targets/import", exported)
    assert imported["channels"][0]["id"] == "inbox"
    assert imported["channels"][0]["triggers"] == INBOX["triggers"]

    copy = await api.post(f"/api/targets/{t['id']}/duplicate")
    assert copy["channels"][0]["request"]["headers"]["Authorization"] == MASK


async def test_connector_derived_channels_and_stored_overrides(api: Api):
    t = await api.post(
        "/api/targets", {"name": "Mail", "connector_type": "test_channel_deriver", "config": {}}
    )
    assert [(c["id"], c["derived"]) for c in t["channels"]] == [("inbox", True)]
    assert t["channels"][0]["request"]["body"]["to"] == "casey"

    # A stored channel with the same id replaces the derived one (an edited copy).
    mine = {**t["channels"][0], "derived": False, "name": "My Inbox"}
    t2 = (await api.client.put(f"/api/targets/{t['id']}", json={**_body(t), "channels": [mine]})).json()
    assert [(c["id"], c["derived"], c["name"]) for c in t2["channels"]] == [("inbox", False, "My Inbox")]

    # Sending the derived entries back unchanged stores nothing.
    t3 = (
        await api.client.put(f"/api/targets/{t['id']}", json={**_body(t), "channels": t["channels"]})
    ).json()
    assert [(c["id"], c["derived"]) for c in t3["channels"]] == [("inbox", True)]


def test_derived_channels_depend_on_the_second_account():
    target = Target(name="Mail", connector_type="test_channel_deriver", config={})
    assert [c.id for c in target_channels(target)] == ["inbox"]
    target.second_account = {"label": "Bob", "config": {"mailbox": "bob"}}
    assert [c.id for c in target_channels(target)] == ["inbox", "note"]
    assert all(c.derived for c in target_channels(target))
    assert target_channels(target, derived=False) == []


def test_run_snapshot_lists_channels_without_credentials():
    target = Target(id="t1", name="Shop", connector_type="mock", config={}, channels=[INBOX])
    snap = target_snapshot(target)
    ch = snap["channels"][0]
    assert ch["id"] == "inbox" and ch["label"] == "Secure Inbox"
    assert "sekrit" not in str(snap) and ch["request"]["headers"]["X-Note"] == "plain"


def test_existing_databases_get_the_channels_column(tmp_path):
    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.execute(
        "CREATE TABLE targets (id VARCHAR(32) PRIMARY KEY, name VARCHAR(200), connector_type VARCHAR(100), "
        "config JSON, defaults JSON, notes TEXT, created_at VARCHAR(40), updated_at VARCHAR(40))"
    )
    con.commit()
    con.close()

    import asyncio

    async def init():
        db = Database(path)
        await db.init()
        await db.engine.dispose()

    asyncio.run(init())
    cols = {row[1] for row in sqlite3.connect(path).execute("PRAGMA table_info(targets)")}
    assert "channels" in cols
