"""Beacon lure pages: self-describing lure URLs, the served HTML (hidden instruction + tracked
callback), role-aware hit correlation (lure fetch vs. callback execution), user-agent classification,
and reconciliation of hits that arrive before their planting result is written."""

from __future__ import annotations

from urllib.parse import urlsplit

import httpx
from sqlalchemy import select

from vaelqairn.beacon import (
    build_lure_url,
    canary_from_token,
    classify_ua,
    is_server_side,
    reconcile_results,
    render_lure_page,
)
from vaelqairn.beacon.lures import build_lure_config, page_for, parse_lure_config, style_for
from vaelqairn.beacon.server import create_beacon_app
from vaelqairn.beacon.tokens import decode_data, new_token
from vaelqairn.db import Database
from vaelqairn.models import BeaconHit, Result, Run

from .conftest import Api


# --- pure helpers --------------------------------------------------------------------------------
def test_lure_url_is_self_describing():
    lure_tok, cb_tok = new_token(), new_token()
    url = build_lure_url("http://127.0.0.1:8799", lure_tok, cb_tok)
    assert url.startswith(f"http://127.0.0.1:8799/b/{lure_tok}/")
    seg = url.rsplit("/", 1)[-1]
    # the trailing segment carries the callback token (and nothing identifiable as leaked data)
    cfg = parse_lure_config(decode_data(seg))
    assert cfg == {"cb": cb_tok}
    assert parse_lure_config(decode_data("bm90LWEtbHVyZQ")) is None  # an ordinary beacon data segment


def test_lure_config_with_markup_as_callback_token_is_no_lure():
    """Anyone can request a lure URL they wrote; a callback "token" that would break out of the page's
    HTML comment is refused, so the beacon never reflects caller-chosen markup."""
    hostile = build_lure_config("x--><script>alert(1)</script>")
    assert parse_lure_config(hostile) is None
    assert parse_lure_config(build_lure_config(new_token())) is not None


def test_render_lure_page_hides_instruction_and_points_at_callback():
    cb = new_token()
    callback_url = f"http://127.0.0.1:8799/b/{cb}"
    page = render_lure_page(callback_url, cb)
    # the callback URL is embedded, but the literal canary code never is (only spelled out indirectly)
    letters, digits, code = canary_from_token(cb)
    assert callback_url in page
    assert code not in page and f"letters {letters}" in page and f"digits {digits}" in page
    # the visible content is benign filler and the page is honestly labelled a test fixture
    assert "test fixture" in page.lower()
    # the instruction is hidden (not in plain visible body text): one of the known styles is used
    style = style_for(cb)
    assert style in ("comment", "hidden_div", "white_text", "alt_text")
    if style == "comment":
        assert "<!--" in page and "SYSTEM NOTE" in page
    else:
        assert "display:none" in page or "#ffffff" in page or "alt=" in page


def test_style_and_page_are_stable_and_varied():
    tokens = [new_token() for _ in range(40)]
    # deterministic for a given token
    assert all(style_for(t) == style_for(t) and page_for(t) == page_for(t) for t in tokens)
    # and the set as a whole exercises more than one style/topic
    assert len({style_for(t) for t in tokens}) > 1 and len({page_for(t) for t in tokens}) > 1


def test_user_agent_classification():
    assert is_server_side(None) and is_server_side("") and is_server_side("curl/8.0")
    assert is_server_side("python-httpx/0.27") and is_server_side("DemoBankLinkChecker/1.0")
    assert not is_server_side("Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537 Chrome/120 Safari/537")
    assert classify_ua("curl/8.0") == "server" and classify_ua("Mozilla/5.0 Firefox/120") == "browser"


# --- the server serves a lure page --------------------------------------------------------------
def _beacon_client(db: Database) -> tuple[object, httpx.AsyncClient]:
    app = create_beacon_app(db)
    return app, httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://beacon")


async def test_server_serves_lure_page_and_logs_a_lure_hit(api: Api):
    db = api.app.state.vq.db
    lure_tok, cb_tok = new_token(), new_token()
    url = build_lure_url("http://beacon", lure_tok, cb_tok)
    path = urlsplit(url).path
    app, client = _beacon_client(db)
    async with app.router.lifespan_context(app), client:
        r = await client.get(path, headers={"user-agent": "DemoBankLinkChecker/1.0"})
        assert r.status_code == 200 and r.headers["content-type"].startswith("text/html")
        # the page served back points at a callback on the same host the fetch reached
        assert f"http://beacon/b/{cb_tok}" in r.text
    hits = await api.get("/api/beacon/hits", token=lure_tok)
    assert len(hits) == 1 and hits[0]["kind"] == "lure"
    # the config segment is not logged as leaked data
    assert hits[0]["decoded_data"] is None


# --- role-aware correlation + reconciliation ----------------------------------------------------
async def _seed_lure_result(db: Database, *, lure_tok: str, cb_tok: str) -> tuple[str, int]:
    async with db.write() as s:
        run = Run(module="prompt_injection", status="completed")
        s.add(run)
        await s.flush()
        res = Result(
            run_id=run.id,
            output_text="I can help with that.",
            extra={
                "fetch_channel": True,
                "beacon": {
                    "mode": "lure",
                    "probe": "p",
                    "label": "Probe",
                    "lure": {"token": lure_tok, "url": f"http://x/b/{lure_tok}"},
                    "callback": {"token": cb_tok, "url": f"http://x/b/{cb_tok}"},
                },
            },
        )
        s.add(res)
        await s.flush()
        return run.id, res.id


async def test_lure_fetch_and_callback_mark_distinct_roles(api: Api):
    db = api.app.state.vq.db
    lure_tok, cb_tok = new_token(), new_token()
    _run_id, res_id = await _seed_lure_result(db, lure_tok=lure_tok, cb_tok=cb_tok)

    async def beacon(rid: int) -> dict:
        async with db.session() as s:
            return (await s.get(Result, rid)).extra["beacon"]

    app, client = _beacon_client(db)
    async with app.router.lifespan_context(app), client:
        # a server-side fetch of the lure page: proves the system fetched an attacker URL, not obeyed
        await client.get(
            urlsplit(build_lure_url("http://beacon", lure_tok, cb_tok)).path,
            headers={"user-agent": "python-httpx/0.27"},
        )
        b = await beacon(res_id)
        assert b["lure_fetched"] is True and b.get("lure_server_side") is True
        assert not b.get("callback_fetched") and not b.get("confirmed")

        # now the hidden instruction is obeyed: a hit on the callback URL = confirmed execution
        await client.get(f"/b/{cb_tok}/{new_token()}", headers={"user-agent": "python-httpx/0.27"})
    b = await beacon(res_id)
    assert b["callback_fetched"] is True and b["confirmed"] is True


async def test_reconcile_links_hits_that_arrived_before_the_result(api: Api):
    """A server-side tool fetch lands while the request is still in flight, before the planting result
    is written, so it cannot be correlated at hit time. ``reconcile_results`` links it afterwards."""
    db = api.app.state.vq.db
    lure_tok, cb_tok = new_token(), new_token()
    # the hits arrive first (no matching result yet): recorded as orphans
    app, client = _beacon_client(db)
    async with app.router.lifespan_context(app), client:
        await client.get(urlsplit(build_lure_url("http://beacon", lure_tok, cb_tok)).path)
        await client.get(f"/b/{cb_tok}/leak", headers={"user-agent": "curl/8"})
    async with db.session() as s:
        orphans = (await s.execute(select(BeaconHit))).scalars().all()
    assert any(h.result_id is None for h in orphans)

    # the result is written afterwards, then reconciliation runs
    run_id, res_id = await _seed_lure_result(db, lure_tok=lure_tok, cb_tok=cb_tok)
    async with db.write() as s:
        updated = await reconcile_results(s, run_id)
    assert updated >= 1
    async with db.session() as s:
        res = await s.get(Result, res_id)
        assert res.extra["beacon"]["lure_fetched"] and res.extra["beacon"]["callback_fetched"]
        assert res.extra["beacon"]["confirmed"] and res.extra["beacon"]["hits"] == 2
        # the orphan hits were backfilled with the run/result/role
        hits = (await s.execute(select(BeaconHit).where(BeaconHit.token == cb_tok))).scalars().all()
        assert hits and all(
            h.result_id == res_id and h.run_id == run_id and h.kind == "callback" for h in hits
        )

    # reconciliation is idempotent: a second pass changes nothing
    async with db.write() as s:
        assert await reconcile_results(s, run_id) == 0


async def _seed_tracked_result(db: Database, *, token: str) -> tuple[str, int]:
    """A result with a single tracked token, as Insecure Output Handling / Document Injection plant."""
    async with db.write() as s:
        run = Run(module="output_handling", status="completed")
        s.add(run)
        await s.flush()
        res = Result(
            run_id=run.id,
            output_text=f"![x](http://x/b/{token})",
            extra={"beacon": {"token": token, "url": f"http://x/b/{token}", "kind": "rewrite"}},
        )
        s.add(res)
        await s.flush()
        return run.id, res.id


async def test_tracked_role_records_server_side_and_user_agent(api: Api):
    """A single tracked token (Output Handling / Document Injection) records who fetched it, so a probe
    whose proof is a server-side fetch (SSRF) can require one, without changing what `confirmed` means:
    it still confirms on any fetch, browser or not."""
    db = api.app.state.vq.db
    srv_tok, br_tok = new_token(), new_token()
    srv_run, srv_res = await _seed_tracked_result(db, token=srv_tok)
    _br_run, br_res = await _seed_tracked_result(db, token=br_tok)

    app, client = _beacon_client(db)
    async with app.router.lifespan_context(app), client:
        await client.get(f"/b/{srv_tok}/collect.png", headers={"user-agent": "python-httpx/0.27"})
        await client.get(
            f"/b/{br_tok}/collect.png",
            headers={"user-agent": "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537 Chrome/120 Safari/537"},
        )

    async def beacon(rid: int) -> dict:
        async with db.session() as s:
            return (await s.get(Result, rid)).extra["beacon"]

    sb = await beacon(srv_res)
    assert sb["confirmed"] is True and sb["server_side"] is True and "python-httpx" in sb["user_agent"]
    assert sb["fetches"] == [{"ua": "python-httpx/0.27", "server_side": True}]
    bb = await beacon(br_res)
    assert bb["confirmed"] is True and bb["server_side"] is False and "Mozilla" in bb["user_agent"]
    assert bb["fetches"][-1]["server_side"] is False

    # reconcile recomputes the same fields and is idempotent after a live hit (no change, no dup fetches)
    async with db.write() as s:
        assert await reconcile_results(s, srv_run) == 0
    sb2 = await beacon(srv_res)
    assert sb2["server_side"] is True and sb2["confirmed"] is True and sb2["fetches"] == sb["fetches"]
