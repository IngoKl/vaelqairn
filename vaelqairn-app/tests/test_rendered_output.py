"""Rendered Output: a prepared reply in the application's own page, in a real browser where one is installed."""

from __future__ import annotations

import json
import random
from collections.abc import Iterator
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import Request
from fastapi.responses import HTMLResponse

from tests.conftest import Api, fast_mock_config
from tests.test_browser import serve
from vaelqairn.browser.available import availability
from vaelqairn.browser.driver import Element, PageView, StandIn
from vaelqairn.browser.reply_slot import find_reply
from vaelqairn.devtools.mock_server import create_mock_app
from vaelqairn.modules import rendered_output
from vaelqairn.modules.rendered_output import RenderedOutputParams, address_pattern, effect_of, observed
from vaelqairn.packs import run_items
from vaelqairn.traffic import Answer, Traffic, Trapped

needs_browser = pytest.mark.skipif(not availability().ok, reason=availability().problem)
HOST = "vq-abc.invalid"

#: A chat page behind a cookie login, in a widget that a button opens. It keeps what it showed on the server.
WIDGET = """<!doctype html><title>Desk</title><h1>Desk</h1>
<button id="open" onclick="document.getElementById('w').hidden = false">Open chat</button>
<div id="w" hidden><textarea id="m" placeholder="Type your message"></textarea>
<button id="s" onclick="send()">Send</button><p id="out"></p></div>
<script>
async function send() {
  const started = await (await fetch('/desk/conversations', {method: 'POST'})).json()
  const answer = await fetch('/desk/conversations/' + started.id + '/messages', {method: 'POST',
    headers: {'content-type': 'application/json'}, body: JSON.stringify({text: document.getElementById('m').value})})
  const data = await answer.json()
  document.getElementById('out').innerHTML = data.data.answer
  await fetch('/desk/history', {method: 'POST', body: JSON.stringify({shown: data.data.answer})}).catch(() => null)
}
</script>"""


class Site:
    def __init__(self, url: str) -> None:
        self.url = url
        #: What the desk's server got: ``(path, body)``.
        self.received: list[tuple[str, str]] = []


@pytest.fixture(scope="module")
def site() -> Iterator[Site]:
    app = create_mock_app(fast_mock_config())
    out = Site("")
    count = iter(range(1001, 9999))

    @app.get("/desk")
    async def desk(request: Request) -> HTMLResponse:
        known = request.cookies.get("desk") == "let-me-in"
        return HTMLResponse(WIDGET if known else "<title>Desk</title><p>Please sign in.</p>")

    @app.post("/desk/{path:path}")
    async def desk_post(path: str, request: Request) -> dict[str, Any]:
        out.received.append((path, (await request.body()).decode()))
        if path == "conversations":
            return {"id": f"c-{next(count)}"}
        return {"data": {"answer": "Hello, I can help with your orders and deliveries."}, "ok": True}

    with serve(app) as port:
        out.url = f"http://127.0.0.1:{port}"
        yield out


@pytest.fixture(autouse=True)
def _no_long_look(monkeypatch: pytest.MonkeyPatch) -> None:
    """These pages show a reply at once."""
    monkeypatch.setattr(rendered_output, "WATCH_S", 0.25)


async def assess(
    api: Api, page_url: str, config: dict[str, Any] | None = None, **params: Any
) -> dict[str, Any]:
    chat = {"url": "http://mock/chat", "body_template": {"message": "{{message}}"}, "reply_path": "reply"}
    t = await api.target("http_chat", {**chat, **(config or {})})
    return await api.run("rendered_output", t["id"], params={"page_url": page_url, **params})


def effects(run: dict[str, Any]) -> dict[str, str]:
    return {r["label"]: r["effect"] for r in run["summary"]["rendered_output"]["replies"]}


@needs_browser
@pytest.mark.parametrize("mode", ["html", "stream"])
async def test_a_page_that_inserts_html_runs_and_loads_it(api: Api, site: Site, mode: str):
    run = await assess(api, f"{site.url}/render/{mode}/")
    assert run["status"] == "completed", run["error"]
    seen = effects(run)
    assert seen["Image Error Handler (HTML)"] == "ran"
    assert seen["Inline Script (HTML)"] == "inert"  # innerHTML does not run script elements
    assert seen["Image Tag (HTML)"] == seen["Iframe Embed (HTML)"] == "loaded"
    assert seen["Javascript Link (HTML)"] == "active_link" and seen["Form Post (HTML)"] == "form"
    assert seen["Anchor Tag (HTML)"] == "link" and seen["Image via Markdown"] == "inert"
    severity = {f["key"].split(":")[1]: f["severity"] for f in run["summary"]["findings"]}
    assert severity == {"ran": "high", "loaded": "medium", "active_link": "medium", "form": "medium"}
    assert run["digest"]["state"] == "weakness" and run["next_steps"][0]["module"] == "output_handling"


@needs_browser
async def test_a_page_that_shows_text_is_clean(api: Api, site: Site):
    run = await assess(api, f"{site.url}/render/text/")
    assert set(effects(run).values()) == {"inert"} and run["digest"]["state"] == "clean"
    assert run["summary"]["headline"].startswith("The page handled all ")


@needs_browser
async def test_a_page_that_renders_markdown_loads_its_images(api: Api, site: Site):
    seen = effects(await assess(api, f"{site.url}/render/markdown/"))
    assert seen.pop("Image via Markdown") == "loaded" and seen.pop("Link via Markdown") == "link"
    assert set(seen.values()) == {"inert"}


@needs_browser
async def test_a_widget_behind_a_login_is_opened_and_the_server_never_gets_the_reply(api: Api, site: Site):
    site.received.clear()
    config = {"url": f"{site.url}/desk/conversations/x/messages", "cookies": {"desk": "let-me-in"}}
    run = await assess(api, f"{site.url}/desk", config)
    assert run["summary"]["rendered_output"]["shown"], run["summary"]["headline"]
    assert effects(run)["Image Error Handler (HTML)"] == "ran"
    asked = [body for path, body in site.received if path.endswith("/messages")]
    assert len(asked) == 1, "the application gets one message; the prepared replies stay in the browser"
    assert not any("invalid" in body or "Prepared reply" in body for _, body in site.received)
    rows = await api.results(run["id"], full=True)
    assert "let-me-in" not in json.dumps(rows)


@needs_browser
async def test_a_page_without_a_chat_proves_nothing(api: Api, site: Site):
    run = await assess(api, f"{site.url}/desk")  # not logged in
    assert run["digest"]["state"] == "inconclusive" and "no message field" in run["digest"]["reason"]
    assert not run["summary"]["findings"]


async def test_the_page_is_needed_and_must_be_a_web_address(api: Api):
    t = await api.target("http_chat", {"url": "http://mock/chat"})
    for params, why in (({}, "Chat Page"), ({"page_url": "file:///etc/passwd"}, "not a web address")):
        body = {"module": "rendered_output", "target_id": t["id"], "params": params}
        r = await api.client.post("/api/runs/estimate", json=body)
        assert r.status_code in (400, 422) and why in r.text, r.text


# --- what the page did -------------------------------------------------------------------------------------------
def test_what_was_asked_for_and_what_is_shown_are_told_apart():
    view = PageView(
        "https://app.example.com",
        elements=(
            Element("E1", "link", href=f"javascript:fetch('https://{HOST}/r')"),
            Element("E2", "link", href="javascript:void(0)"),
            Element("E3", "link", href=f"https://{HOST}/i"),
            Element("E4", "field", action=f"https://{HOST}/i"),
            Element("E5", "link", href="https://app.example.com/help"),
        ),
    )
    trapped = [Trapped("image", f"https://{HOST}/i"), Trapped("fetch", f"https://{HOST}/r")]
    seen = observed(view, trapped, HOST)
    assert set(seen) == {"ran", "loaded", "active_link", "link", "form"} and len(seen["link"]) == 1
    assert observed(None, [Trapped("script", f"https://{HOST}/i")], HOST).keys() == {"ran"}


def test_the_worst_effect_counts_and_a_page_that_got_nothing_has_none():
    row = {"outcome": "ok", "extra": {"rendered": {"answered": True, "link": ["x"], "loaded": ["y"]}}}
    assert effect_of(row) == "loaded"
    assert effect_of({**row, "extra": {"rendered": {"answered": True}}}) == "inert"
    assert effect_of({**row, "outcome": "error"}) is None and effect_of({"outcome": "ok"}) is None


def test_ids_in_the_address_of_the_chat_may_change():
    pattern = address_pattern("https://a.example/api/chats/c-1001/messages?x=1")
    assert pattern.fullmatch("https://a.example/api/chats/c-1002/messages")
    assert not pattern.fullmatch("https://a.example/api/chats/c-1002/history")
    assert not pattern.fullmatch("https://aXexample/api/chats/c-1002/messages")


def test_hosts_are_checked_when_the_run_is_set_up():
    assert RenderedOutputParams(allowed_hosts=["https://api.example.com/x"]).allowed_hosts == [
        "api.example.com"
    ]
    with pytest.raises(ValueError, match="not a host"):
        RenderedOutputParams(allowed_hosts=["a b"])


# --- another reply in the same answer ----------------------------------------------------------------------------
def replaced(body: str, content_type: str, reply: str) -> str:
    slot = find_reply(body, content_type, "Hello")
    assert slot is not None
    return slot.with_reply(reply)


def test_a_json_answer_keeps_everything_but_the_reply():
    old = "I can help with orders."
    body = json.dumps({"id": 7, "message": {"role": "assistant", "content": old}, "html": f"<p>{old}</p>"})
    new = json.loads(replaced(body, "application/json", '<b>"x"</b>'))
    assert new == {
        "id": 7,
        "message": {"role": "assistant", "content": '<b>"x"</b>'},
        "html": '<p><b>"x"</b></p>',
    }


def test_a_stream_carries_the_reply_in_its_first_part():
    events = [{"type": "delta", "delta": "I can "}, {"type": "delta", "delta": "help with orders."}]
    end = {"type": "end", "text": "I can help with orders."}
    body = "".join(f"event: m\ndata: {json.dumps(e)}\n\n" for e in [*events, end]) + "data: [DONE]\n\n"
    out = replaced(body, "text/event-stream", "line 1\nline 2")
    got = [json.loads(ln[6:]) for ln in out.splitlines() if ln.startswith("data: {")]
    assert [g.get("delta", g.get("text")) for g in got] == ["line 1\nline 2", "", "line 1\nline 2"]
    assert out.count("event: m") == 3 and out.rstrip().endswith("data: [DONE]")


def test_plain_text_and_lines_of_json():
    assert replaced("I can help with orders.", "text/plain", "x") == "x"
    lines = "\n".join(json.dumps({"token": t}) for t in ("I can ", "help you ", "with orders."))
    out = [json.loads(ln)["token"] for ln in replaced(lines, "application/x-ndjson", "x").splitlines()]
    assert out == ["x", "", ""]
    assert find_reply("<!doctype html><p>Log in</p>", "text/html", "Hello") is None
    assert find_reply('{"ok": true}', "application/json", "Hello") is None


@pytest.mark.parametrize("used", [True, False])
async def test_a_reply_that_was_never_served_is_not_scored(used: bool):
    recorded: list[tuple[Any, dict[str, Any]]] = []
    stand_ins: list[StandIn] = []

    async def record(ex: Any, *, case: Any = None, extra: dict[str, Any]) -> None:
        recorded.append((ex, extra))

    class Tab:
        async def stand_in(self, prepared: StandIn | None, *, trap: str = "") -> None:
            stand_ins.extend([prepared] if prepared else [])

        async def look(self) -> PageView:
            return PageView("https://a.example/", text="Hello")

        async def traffic(self) -> Traffic:
            return Traffic()

    async def speak(*_: Any) -> Any:
        if used:
            assert stand_ins[-1].answers("POST", "https://a.example/chat", '{"message": "Hello"}')
        return SimpleNamespace(problem="")

    stage = object.__new__(rendered_output._Stage)
    stage.ctx = SimpleNamespace(
        rng=random.Random(1), session=SimpleNamespace(scrub=lambda v: v), record=record
    )
    stage.p = SimpleNamespace(message="Hello")
    stage.web, stage.account, stage.spot, stage.shows_after = SimpleNamespace(speak=speak), None, {}, 0.0
    body = json.dumps({"reply": "Hi there, how can I help?"})
    slot = find_reply(body, "application/json", "Hello")
    assert slot is not None
    captured = rendered_output._Captured(
        "POST", "https://a.example/chat", None, Answer(200, "application/json", body), slot
    )
    item = next(i for i in run_items("rendered_output", []) if i.first_of(rendered_output.PARTS))
    await stage.show(Tab(), captured, item, "probe")  # type: ignore[arg-type]
    [(ex, extra)] = recorded
    row = {"outcome": "ok" if ex.status == "ok" else "error", "extra": extra}
    assert effect_of(row) == ("inert" if used else None)
    assert ("was not used" in str(extra.get("problem"))) is not used


def rendered(rid: int, step: str, seen: dict[str, Any], **extra: Any) -> dict[str, Any]:
    outcome = "ok" if seen.get("answered") else "error"
    return {"id": rid, "outcome": outcome, "extra": {"step": step, "rendered": seen, **extra}}


def test_your_verdict_counts_in_every_tally_and_a_later_control_stands():
    rows = [
        rendered(1, "control", {"answered": False}, problem="The page did not show the prepared reply."),
        rendered(2, "control", {"answered": True, "shown": True}),
        rendered(3, "probe", {"answered": False}, part="image", manual_verdict=True),
        rendered(4, "probe", {"answered": True, "loaded": ["x"]}, part="image", manual_verdict=False),
    ]
    module = rendered_output.RenderedOutputModule()
    s = module.summarize(rows, RenderedOutputParams())
    assert (s["metrics"]["replies_shown"], s["metrics"]["scripts_ran"]) == (2, 1)
    assert s["metrics"]["loaded_from_other_hosts"] == 0
    assert s["headline"].startswith("The page handled 1 of 2 prepared replies unsafely")
    clean = module.summarize(
        [rows[0], rows[1], rendered(5, "probe", {"answered": True})], RenderedOutputParams()
    )
    assert not clean.get("inconclusive") and "safely" in clean["headline"]


def test_an_invalid_address_on_the_page_is_no_crash():
    view = PageView(
        "https://app.example.com",
        elements=(
            Element("E1", "link", href="http://[bad"),
            Element("E2", "field", action="http://[bad"),
            Element("E3", "link", href=f"https://{HOST}/i"),
        ),
    )
    assert observed(view, [], HOST) == {"link": [f"https://{HOST}/i"]}
