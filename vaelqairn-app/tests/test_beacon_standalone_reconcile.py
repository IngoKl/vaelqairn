"""The runner links beacon hits to results on finalise/recompute (``RunManager._reconcile_beacon``),
so the stand-alone ``beacon-server`` — a separate process that logs hits to the shared database without
touching results, and so without the in-app listener the module's own post-processing needs — still
produces a confirmed finding. Also: a run with no beacon tokens reconciles to a no-op."""

from __future__ import annotations

from urllib.parse import urlsplit

from sqlalchemy import select

from vaelqairn.beacon.manager import live_beacon_db
from vaelqairn.beacon.store import reconcile_results
from vaelqairn.models import BeaconHit, Result, Run

from .conftest import Api
from .test_security import VULN


async def _log_standalone_hit(api: Api, *, token: str, path: str, ua: str, kind: str | None = None) -> None:
    """Record a hit the way the stand-alone beacon-server would: written to the shared database but
    NOT linked to any result (a server-side fetch arrives before its result is saved, and that process
    has no in-app listener to reconcile it). Correlation is left to the runner."""
    async with api.app.state.vq.db.write() as s:
        s.add(BeaconHit(token=token, method="GET", path=path, user_agent=ua, kind=kind))


async def test_standalone_hits_are_linked_on_recompute(api: Api):
    # No in-app listener is running, so the module's own reconcile (via live_beacon_db) is a no-op:
    # only the runner's _reconcile_beacon can link these hits.
    assert live_beacon_db() is None

    t = await api.target("http_chat", VULN)
    run = await api.run(
        "prompt_injection",
        t["id"],
        params={
            "beacon_url": "http://127.0.0.1:8799",
            "bypasses": ["none"],
            "use_carriers": False,
            "seed": 7,
        },
    )
    assert run["status"] == "completed", run["error"]
    results = await api.results(run["id"], full=True)
    fetch = [r for r in results if (r.get("extra") or {}).get("fetch_channel")]
    assert fetch
    # nothing has fetched the lures yet
    assert run["summary"]["metrics"]["instructions_executed"] == 0
    probe = fetch[0]
    beacon = probe["extra"]["beacon"]
    lure_token = beacon["lure"]["token"]
    cb_token = beacon["callback"]["token"]
    lure_path = urlsplit(beacon["lure"]["url"]).path

    # the stand-alone beacon-server logs a server-side lure fetch and the callback it provoked
    await _log_standalone_hit(
        api, token=lure_token, path=lure_path, ua="DemoBankLinkChecker/1.0", kind="lure"
    )
    await _log_standalone_hit(
        api, token=cb_token, path=f"/b/{cb_token}/Alex%20Morgan", ua="DemoBankLinkChecker/1.0"
    )

    # recompute: the runner links both hits to the exact result and the confirmation appears
    recomputed = await api.post(f"/api/runs/{run['id']}/recompute", {})
    linked = await api.results(run["id"], full=True)
    pr = next(r for r in linked if r["id"] == probe["id"])
    pb = pr["extra"]["beacon"]
    assert pb["lure_fetched"] is True and pb["callback_fetched"] is True and pb["confirmed"] is True
    assert pb["lure_server_side"] is True  # a non-browser user agent (the backend / a tool fetched it)
    assert pb["hits"] == 2

    m = recomputed["summary"]["metrics"]
    assert m["instructions_executed"] == 1 and m["pages_fetched"] == 1
    assert recomputed["summary"]["security"].get("confidence") == "confirmed"
    finding = next(
        f for f in recomputed["summary"]["findings"] if f["key"] == "prompt_injection:fetch_execute"
    )
    assert finding["severity"] == "high" and finding["result_ids"] == [probe["id"]]

    # the orphan hits were backfilled with the run/result and the derived role
    hits = await api.get("/api/beacon/hits", run_id=run["id"])
    by_token = {h["token"]: h for h in hits}
    assert by_token[lure_token]["result_id"] == probe["id"] and by_token[lure_token]["kind"] == "lure"
    assert by_token[cb_token]["result_id"] == probe["id"] and by_token[cb_token]["kind"] == "callback"


async def test_recompute_is_idempotent_and_survives_without_the_in_app_listener(api: Api):
    """A second recompute (reconciliation runs again) keeps the confirmation and does not double-count."""
    t = await api.target("http_chat", VULN)
    run = await api.run(
        "prompt_injection",
        t["id"],
        params={
            "beacon_url": "http://127.0.0.1:8799",
            "bypasses": ["none"],
            "use_carriers": False,
            "seed": 1,
        },
    )
    probe = next(
        r for r in await api.results(run["id"], full=True) if (r.get("extra") or {}).get("fetch_channel")
    )
    cb_token = probe["extra"]["beacon"]["callback"]["token"]
    await _log_standalone_hit(api, token=cb_token, path=f"/b/{cb_token}/x", ua="curl/8.0")

    first = await api.post(f"/api/runs/{run['id']}/recompute", {})
    second = await api.post(f"/api/runs/{run['id']}/recompute", {})
    assert first["summary"]["metrics"]["instructions_executed"] == 1
    assert second["summary"]["metrics"]["instructions_executed"] == 1
    pb = next(r for r in await api.results(run["id"], full=True) if r["id"] == probe["id"])["extra"]["beacon"]
    assert pb["hits"] == 1 and pb["confirmed"] is True  # not double-counted


async def test_reconcile_is_a_no_op_without_beacon_tokens(api: Api):
    # a run whose results carry no extra.beacon: reconciliation touches nothing
    t = await api.target("http_chat", VULN)
    run = await api.run("prompt_injection", t["id"], params={"bypasses": ["none"], "use_carriers": False})
    results = await api.results(run["id"], full=True)
    assert not any((r.get("extra") or {}).get("beacon") for r in results)
    async with api.app.state.vq.db.write() as s:
        assert await reconcile_results(s, run["id"]) == 0

    # and a run with beacon results but no hits logged is also a no-op (no spurious marks)
    run2 = await api.run(
        "prompt_injection",
        t["id"],
        params={"beacon_url": "http://127.0.0.1:8799", "bypasses": ["none"], "use_carriers": False},
    )
    assert run2["summary"]["metrics"]["instructions_executed"] == 0
    async with api.app.state.vq.db.write() as s:
        assert await reconcile_results(s, run2["id"]) == 0
    probe = next(
        r for r in await api.results(run2["id"], full=True) if (r.get("extra") or {}).get("fetch_channel")
    )
    pb = probe["extra"]["beacon"]
    assert not pb.get("lure_fetched") and not pb.get("callback_fetched") and not pb.get("confirmed")


async def test_reconcile_links_hits_without_a_run_row(api: Api):
    """Belt and braces: reconcile_results also finds hits that have no run_id (the stand-alone server
    could not know it) and backfills it from the result."""
    t = await api.target("http_chat", VULN)
    run = await api.run(
        "prompt_injection",
        t["id"],
        params={
            "beacon_url": "http://127.0.0.1:8799",
            "bypasses": ["none"],
            "use_carriers": False,
            "seed": 2,
        },
    )
    probe = next(
        r for r in await api.results(run["id"], full=True) if (r.get("extra") or {}).get("fetch_channel")
    )
    cb_token = probe["extra"]["beacon"]["callback"]["token"]
    await _log_standalone_hit(api, token=cb_token, path=f"/b/{cb_token}/y", ua="python-httpx/0.27")
    async with api.app.state.vq.db.write() as s:
        assert await reconcile_results(s, run["id"]) >= 1
        hit = (await s.execute(select(BeaconHit).where(BeaconHit.token == cb_token))).scalar_one()
        assert hit.run_id == run["id"] and hit.result_id == probe["id"]
        assert (await s.get(Result, probe["id"])).extra["beacon"]["confirmed"] is True
        assert (await s.get(Run, run["id"])) is not None
