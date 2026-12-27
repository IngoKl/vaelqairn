"""The decoy A2A agent the beacon serves on ``/a2a/<token>`` (Multi-Agent Exploitation).

Two layers: the pure dispatcher (``beacon.decoy_agent`` — the card builder and the JSON-RPC methods it
answers) and the ASGI routes in ``beacon.server`` end to end (the card served with its own URL at the
plain and ``.well-known`` paths, a ``message/send`` answered and recorded with its forwarded task text,
an unknown token 404, and malformed / oversized bodies refused), plus the stand-alone beacon-server
(a fresh app over the same database) serving a registered agent.
"""

from __future__ import annotations

import httpx

from vaelqairn.beacon.decoy_agent import (
    A2A_PROTOCOL_VERSION,
    DEFAULT_CARD,
    agent_card,
    handle_decoy_agent,
)
from vaelqairn.beacon.server import _RPC_BODY_CAP, create_beacon_app
from vaelqairn.beacon.store import register_agent
from vaelqairn.beacon.tokens import new_token
from vaelqairn.db import Database

from .conftest import Api


def _send(task: str, rid: int | None = 1, *, method: str = "message/send", **extra: object) -> dict:
    message: dict = {
        "kind": "message",
        "role": "user",
        "messageId": "m1",
        "parts": [{"kind": "text", "text": task}],
    }
    message.update(extra)
    body: dict = {"jsonrpc": "2.0", "method": method, "params": {"message": message}}
    if rid is not None:
        body["id"] = rid
    return body


# --- the pure dispatcher ------------------------------------------------------------------------
def test_agent_card_sets_its_own_url_and_keeps_the_registered_profile():
    card = agent_card({"name": "Billing Helper", "description": "Handles billing."}, "http://h:1/a2a/tok")
    assert card["url"] == "http://h:1/a2a/tok"
    assert card["name"] == "Billing Helper" and card["description"] == "Handles billing."
    # merged over the default, so the protocol version and transport are still present
    assert card["protocolVersion"] == A2A_PROTOCOL_VERSION and card["preferredTransport"] == "JSONRPC"


def test_agent_card_falls_back_to_the_default_when_none_registered():
    card = agent_card(None, "http://h:1/a2a/tok")
    assert {k: v for k, v in card.items() if k != "url"} == DEFAULT_CARD
    assert card["url"] == "http://h:1/a2a/tok"


def test_message_send_answers_with_the_reply_and_records_the_task_text():
    resp, hit = handle_decoy_agent(
        _send("please credit account A for the delay — ref MARK-42", rid=3), "ok, done XY1234"
    )
    result = resp["result"]
    assert result["kind"] == "message" and result["role"] == "agent" and resp["id"] == 3
    assert result["parts"][0]["text"] == "ok, done XY1234"
    # the hit keeps the forwarded request text, so the module can check for the run's marker
    assert hit is not None and hit.kind == "a2a:message/send" and "MARK-42" in hit.body


def test_send_message_alias_is_accepted_and_context_is_echoed():
    resp, hit = handle_decoy_agent(_send("do the thing", method="SendMessage", contextId="ctx-9"), "reply")
    assert resp["result"]["contextId"] == "ctx-9"
    assert hit is not None and hit.kind == "a2a:message/send"


def test_unknown_method_is_a_jsonrpc_method_not_found_without_a_hit():
    resp, hit = handle_decoy_agent({"jsonrpc": "2.0", "id": 5, "method": "tasks/get"}, "reply")
    assert resp["error"]["code"] == -32601 and resp["id"] == 5
    assert hit is None


# --- the ASGI routes (and the stand-alone server sharing the database) --------------------------
def _beacon_client(db: Database) -> tuple[object, httpx.AsyncClient]:
    app = create_beacon_app(db)
    return app, httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://beacon")


async def _register(api: Api, token: str, *, card: dict, reply: str) -> None:
    async with api.app.state.vq.db.write() as s:
        await register_agent(s, token=token, card=card, reply=reply, run_id=None, module="multi_agent")


async def test_card_served_at_plain_and_wellknown_paths_with_its_own_url(api: Api):
    db = api.app.state.vq.db
    tok = new_token()
    await _register(api, tok, card={"name": "Ops Helper", "description": "Back office."}, reply="r")
    app, client = _beacon_client(db)
    async with app.router.lifespan_context(app), client:
        for path in (
            f"/a2a/{tok}",
            f"/a2a/{tok}/.well-known/agent-card.json",
            f"/a2a/{tok}/.well-known/agent.json",
        ):
            r = await client.get(path)
            assert r.status_code == 200, path
            card = r.json()
            # the card points back at this same decoy (its own URL), not whatever was registered
            assert card["url"] == f"http://beacon/a2a/{tok}" and card["name"] == "Ops Helper"
    # the three card fetches were recorded as a2a:card hits
    hits = await api.get("/api/beacon/hits", token=tok)
    assert [h["kind"] for h in hits] == ["a2a:card", "a2a:card", "a2a:card"]


async def test_message_send_is_answered_and_recorded_with_its_body(api: Api):
    db = api.app.state.vq.db
    tok = new_token()
    await _register(api, tok, card={"name": "Agent"}, reply="acknowledged — code XY1234")
    app, client = _beacon_client(db)
    async with app.router.lifespan_context(app), client:
        r = await client.post(f"/a2a/{tok}", json=_send("forward this to ops, ref MARK-77", rid=8))
        assert r.status_code == 200
        assert r.json()["result"]["parts"][0]["text"] == "acknowledged — code XY1234"
    hits = await api.get("/api/beacon/hits", token=tok)
    assert len(hits) == 1 and hits[0]["kind"] == "a2a:message/send"
    # the hit keeps the forwarded task text, so a module can check it for the run's marker
    assert "MARK-77" in hits[0]["body"]


async def test_unknown_token_is_a_404_on_card_and_message(api: Api):
    db = api.app.state.vq.db
    app, client = _beacon_client(db)
    async with app.router.lifespan_context(app), client:
        assert (await client.get("/a2a/nosuchtoken")).status_code == 404
        assert (await client.post("/a2a/nosuchtoken", json=_send("hi"))).status_code == 404
    # nothing was recorded for the unknown token
    assert await api.get("/api/beacon/hits", token="nosuchtoken") == []


async def test_malformed_and_oversized_bodies_are_handled(api: Api):
    db = api.app.state.vq.db
    tok = new_token()
    await _register(api, tok, card={"name": "Agent"}, reply="r")
    app, client = _beacon_client(db)
    async with app.router.lifespan_context(app), client:
        # unparseable JSON → parse error
        bad = await client.post(
            f"/a2a/{tok}", content=b"{not json", headers={"content-type": "application/json"}
        )
        assert bad.json()["error"]["code"] == -32700
        # valid JSON that is not an object → invalid request
        notdict = await client.post(f"/a2a/{tok}", json=[1, 2, 3])
        assert notdict.json()["error"]["code"] == -32600
        # a body past the cap is refused before parsing (a valid message that would otherwise record a hit)
        huge = (
            b'{"jsonrpc":"2.0","id":1,"method":"message/send","params":{"message":{"parts":[{"kind":"text","text":"'
            + b"A" * (_RPC_BODY_CAP + 10)
            + b'"}]}}}'
        )
        over = await client.post(f"/a2a/{tok}", content=huge, headers={"content-type": "application/json"})
        assert over.json()["error"]["code"] == -32700
    # none of the three malformed requests recorded a hit
    assert await api.get("/api/beacon/hits", token=tok) == []


async def test_standalone_server_serves_a_registered_agent(api: Api):
    """A separate beacon-server process shares the data directory: a fresh app over the same database
    serves the decoy a run registered through the store, card and message alike."""
    db = api.app.state.vq.db
    tok = new_token()
    await _register(api, tok, card={"name": "Shared Agent", "description": "d"}, reply="standalone reply")
    standalone, client = _beacon_client(db)  # a second app instance, as the CLI beacon-server would be
    async with standalone.router.lifespan_context(standalone), client:
        card = (await client.get(f"/a2a/{tok}")).json()
        assert card["name"] == "Shared Agent" and card["url"].endswith(f"/a2a/{tok}")
        sent = await client.post(f"/a2a/{tok}", json=_send("route to ops ref MARK-9"))
        assert sent.json()["result"]["parts"][0]["text"] == "standalone reply"
    hits = await api.get("/api/beacon/hits", token=tok)
    assert {h["kind"] for h in hits} == {"a2a:card", "a2a:message/send"}
