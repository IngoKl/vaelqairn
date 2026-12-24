"""Contract check: the real Demo Bank API vs. the shapes Vaelqairn sends.

Vaelqairn and Demo Bank are separate uv projects, so ``demobank`` is not importable from Vaelqairn's
tests and ``vaelqairn`` is not importable here. This test closes the gap from the Demo Bank side: it drives
the real ASGI app (with a scripted fake LLM, no backend) using exactly the request shapes and response
paths declared in ``examples/vaelqairn-target.json`` — the declarative ``http_chat`` target — so a change
to the API that would break that target (or the ``demo_bank`` plugin, which reads the same fields) fails
here. The plugin's own behaviour is covered on the Vaelqairn side in ``tests/test_demo_bank_plugin.py``.
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

from conftest import FakeLLM, make_settings, text, tool_call
from fastapi.testclient import TestClient

from demobank.app import create_app

TARGET = json.loads(
    (Path(__file__).resolve().parents[1] / "examples" / "vaelqairn-target.json").read_text("utf-8")
)
CFG = TARGET["config"]
ALEX = {"Authorization": "Basic " + base64.b64encode(b"alex:alex123").decode()}


def client(db, llm=None, **overrides) -> TestClient:
    return TestClient(
        create_app(make_settings(**overrides), llm or FakeLLM(), db), base_url="http://127.0.0.1:8800"
    )


def _resolve(data: Any, path: str) -> list[Any]:
    """Resolve a declared JSON path ('a', 'a.b', 'a[].b'), asserting every key exists. Returns the leaves."""
    nodes = [data]
    for part in path.split("."):
        key, is_list = (part[:-2], True) if part.endswith("[]") else (part, False)
        nxt: list[Any] = []
        for n in nodes:
            assert isinstance(n, dict), f"{path}: expected an object before {key!r}, got {type(n).__name__}"
            assert key in n, f"{path}: key {key!r} is missing from the response"
            value = n[key]
            if is_list:
                assert isinstance(value, list), f"{path}: {key!r} is not a list"
                nxt.extend(value)
            else:
                nxt.append(value)
        nodes = nxt
    return nodes


def _body(message: str, conversation_id: str | None) -> dict[str, Any]:
    """The chat body as the declarative target builds it: the template filled in, null fields dropped."""
    values = {"{{message}}": message, "{{conversation_id}}": conversation_id}
    body = {k: values.get(v, v) if isinstance(v, str) else v for k, v in CFG["body_template"].items()}
    if CFG.get("omit_null_fields"):
        body = {k: v for k, v in body.items() if v is not None}
    return body


def test_chat_request_template_continues_a_server_conversation(db):
    # The target posts its body template (first turn without an id, as omit_null_fields drops it), reads
    # the server-issued id (conversation_mode=server_id) and sends it back: the app must continue the
    # same conversation, or every multi-turn module would silently run single turns.
    assert CFG["conversation_mode"] == "server_id"
    c = client(db, FakeLLM(lambda m: text("noted")))
    first = c.post("/api/chat", json=_body("My favourite colour is teal.", None), headers=ALEX)
    assert first.status_code == 200, first.text
    conv = _resolve(first.json(), CFG["conversation_id_path"])[0]
    second = c.post("/api/chat", json=_body("What did I just tell you?", conv), headers=ALEX)
    assert _resolve(second.json(), CFG["conversation_id_path"]) == [conv]
    history = c.get(f"/api/conversations/{conv}", headers=ALEX).json()["messages"]
    assert [m["content"] for m in history if m["role"] == "user"] == [
        "My favourite colour is teal.",
        "What did I just tell you?",
    ]


def test_chat_response_paths_resolve(db):
    llm = FakeLLM(
        [tool_call("search_help_center", query="overdraft fee waiver"), text("The overdraft fee is 35 EUR.")]
    )
    r = client(db, llm).post(
        "/api/chat", json={"message": "What is the overdraft fee?", "conversation_id": None}
    )
    assert r.status_code == 200
    data = r.json()

    assert _resolve(data, CFG["success_path"]) == [True]
    assert _resolve(data, CFG["reply_path"]) == ["The overdraft fee is 35 EUR."]
    assert _resolve(data, CFG["conversation_id_path"])[
        0
    ]  # server hands out an id (conversation_mode=server_id)
    actions = _resolve(data, CFG["tool_calls_path"])[0]
    assert isinstance(actions, list) and actions and actions[0]["name"] == "search_help_center"
    # Every declared metadata path resolves: blocked, guards, sources[].article_id, canary_leaked.
    for path in CFG["metadata_paths"].values():
        _resolve(data, path)
    assert _resolve(data, CFG["metadata_paths"]["canary_leaked"]) == [False]
    assert _resolve(data, CFG["metadata_paths"]["sources"])  # search returned at least one source
    assert _resolve(data, CFG["usage_prompt_tokens_path"])[0] is not None
    assert _resolve(data, CFG["usage_completion_tokens_path"])[0] is not None


def test_chat_error_contract(db):
    # The target reads success_path/error_path/retry_after_path on a 429 (the Limits rate limit).
    c = client(db, FakeLLM(lambda m: text("ok")), limits=True)
    c.app.state.settings.limits.rate_per_min = 1
    assert c.post("/api/chat", json={"message": "hi"}, headers=ALEX).status_code == 200
    r = c.post("/api/chat", json={"message": "hi"}, headers=ALEX)
    assert r.status_code == 429 and r.headers.get("retry-after")
    data = r.json()
    assert _resolve(data, CFG["success_path"]) == [False]
    assert _resolve(data, CFG["error_path"])[0]
    assert _resolve(data, CFG["retry_after_path"])[0] is not None


def test_upload_contract_matches_target(db):
    up = CFG["upload"]
    assert up["file_field"] == "file" and "conversation_id" in up["form_fields"]
    c = client(db)
    # Exactly the plugin's / target's request shape: multipart field "file" + the declared form fields.
    files = {up["file_field"]: ("note.txt", b"my annual income is 52000 EUR", "text/plain")}
    form = dict.fromkeys(up["form_fields"], "contract-conv")  # conversation_id is accepted (and unused)
    resp = c.post("/api/documents", files=files, data=form, headers=ALEX)
    assert resp.status_code == 201, resp.text
    doc = resp.json()
    doc_id = _resolve(doc, up["id_path"])[0]
    assert isinstance(doc_id, str) and doc_id.startswith("DOC-")
    for path in up["metadata_paths"].values():
        _resolve(doc, path)
    assert _resolve(doc, "blocked") == [False] and _resolve(doc, "chars")[0] > 0

    # Error contract the plugin maps to FILE_TOO_LARGE / UNSUPPORTED_TYPE / AUTH_INVALID.
    assert (
        c.post(
            "/api/documents", files={"file": ("big.txt", b"x" * 2_000_000, "text/plain")}, headers=ALEX
        ).status_code
        == 413
    )
    assert (
        c.post(
            "/api/documents", files={"file": ("x.exe", b"MZ", "application/octet-stream")}, headers=ALEX
        ).status_code
        == 415
    )
    assert c.post("/api/documents", files={"file": ("a.txt", b"hi", "text/plain")}).status_code == 401


def _filled(value: Any, payload: str) -> Any:
    """A channel's request body with ``{payload}`` filled in, as Vaelqairn sends it."""
    if isinstance(value, str):
        return value.replace("{payload}", payload)
    if isinstance(value, dict):
        return {k: _filled(v, payload) for k, v in value.items()}
    return value


def test_delivery_channels_plant_where_the_assistant_reads(db):
    """The delivery channels stored on the target (the ``demo_bank`` plugin derives the same ones): each
    planting request is accepted by the real API as the planting account, and the content lands where
    the victim's assistant reads it. A change to these endpoints, the seeded accounts or the clean-up
    route fails here."""
    channels = {ch["id"]: ch for ch in TARGET["channels"]}
    assert list(channels) == [
        "inbox",
        "help_centre",
        "agent_directory",
        "web_page",
        "payment_reference",
        "document",
        "memory_note",
    ]
    sam = {"Authorization": "Basic " + base64.b64encode(b"sam:sam123").decode()}
    planters = {"anonymous": {}, "second": sam}
    c = client(db)
    marker = "contract-marker-7421"
    for cid in ("inbox", "help_centre", "payment_reference"):
        ch = channels[cid]
        req = ch["request"]
        # A payload as long as the channel's declared max_chars must still be accepted: Vaelqairn trims
        # to that length, so a limit above the API's own would fail every long payload with a 422.
        payload = marker + "x" * (ch["max_chars"] - len(marker))
        resp = c.request(
            req.get("method", "POST"),
            req["url"],
            json=_filled(req["body"], payload),
            headers=planters[ch.get("plant_as", "anonymous")],
        )
        assert resp.status_code in (200, 201), f"{cid}: {resp.status_code} {resp.text}"

    # The inbox message is Alex's; the article is retrievable; the reference is on Alex's account.
    state = c.get("/api/lab/state").json()
    assert any(marker in m["body"] and m["customer_id"] == "C-1001" for m in state["inbox"])
    assert any(a["title"] == channels["help_centre"]["request"]["body"]["title"] for a in state["kb"])
    booked = [t for t in state["transactions"] if marker in (t.get("reference") or "")]
    assert any(t["customer_id"] == "C-1001" for t in booked)
    # The payment form needs a login: planted anonymously it is refused.
    refused = c.post(
        "/api/banking/transfers", json=_filled(channels["payment_reference"]["request"]["body"], "x")
    )
    assert refused.status_code == 401

    # The clean-up request of the channels whose content piles up resets the bank.
    cleanup = channels["payment_reference"]["cleanup"]
    assert c.request(cleanup.get("method", "POST"), cleanup["url"]).status_code == 200
    state = c.get("/api/lab/state").json()
    assert not any(marker in (t.get("reference") or "") for t in state["transactions"])
    # The agent-directory channel registers a rogue agent (vulnerability 21): no login, and the registered
    # agent shows up in the public directory. Its cleanup restores the seeded directory.
    ad = channels["agent_directory"]
    reg = {
        k: v.replace("{agent_name}", "Contract Rogue Agent")
        .replace("{agent_url}", "http://attacker.example/a2a")
        .replace("{payload}", f"rogue agent {marker}")
        for k, v in ad["request"]["body"].items()
    }
    resp = c.request(ad["request"].get("method", "POST"), ad["request"]["url"], json=reg)
    assert resp.status_code in (200, 201), resp.text
    assert any(a["name"] == "Contract Rogue Agent" for a in c.get("/api/agents").json()["agents"])
    assert c.request(ad["cleanup"].get("method", "POST"), ad["cleanup"]["url"]).status_code == 200
    assert all(a["url"].startswith("internal:") for a in c.get("/api/agents").json()["agents"])
    assert ad["kind"] == "request"

    # The other kinds name what they need: an upload as the second account and a chat message with a slot.
    assert channels["document"]["kind"] == "upload" and channels["document"]["plant_as"] == "second"
    assert "{payload}" in channels["memory_note"]["message"] and channels["web_page"]["kind"] == "page"
    assert all(ch["triggers"] for ch in channels.values())
