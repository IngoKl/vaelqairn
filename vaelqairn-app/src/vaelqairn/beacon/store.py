"""Recording beacon hits and correlating them back to runs, results and probes.

A hit is correlated through either the :class:`BeaconToken` metadata table (for tokens minted with
:func:`mint`) or the token a module recorded inline in ``results.extra.beacon.token``. Every matched
result gets its ``extra.beacon`` marked ``confirmed``, so the next summary recompute turns the probe
into a confirmed out-of-band finding.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import Select, delete, func, literal_column, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn.beacon.config import load_beacon_config, save_beacon_config
from vaelqairn.beacon.tokens import beacon_url, decode_data, is_server_side, new_token
from vaelqairn.db import rowcount
from vaelqairn.models import (
    BeaconAgent,
    BeaconHit,
    BeaconMcpServer,
    BeaconPage,
    BeaconToken,
    Result,
    Run,
)
from vaelqairn.util import now_iso

#: Fields returned for a hit over the API / to callers.
HIT_FIELDS = (
    "id",
    "token",
    "run_id",
    "result_id",
    "module",
    "kind",
    "label",
    "received_at",
    "method",
    "path",
    "query",
    "decoded_data",
    "user_agent",
    "referer",
    "source_ip",
    "body",
)


#: The listener is reachable by anyone who can reach its port, so what one request can store is bounded:
#: each recorded text field is cut at this many characters (above what fits in a request head, so a real
#: exfiltrated URL segment is never cut) ...
MAX_HIT_FIELD = 16_000
#: ... and hits tied to no run (scanners, guesses, floods) are kept up to this many, the oldest dropped
#: first. Hits correlated with a run are evidence and are never pruned here.
MAX_UNMATCHED_HITS = 20_000
#: Hits of a run are evidence and are never pruned, so a flood on a known token is bounded when it
#: arrives: past these, a hit still marks its results but is only counted, not stored.
MAX_HITS_PER_TOKEN = 1_000
MAX_HITS_PER_RUN = 20_000
#: The pruning check runs on every this-many-th hit (by id), not on every request.
_PRUNE_EVERY = 200


def _cut(value: str | None) -> str | None:
    return value[:MAX_HIT_FIELD] if value and len(value) > MAX_HIT_FIELD else value


async def _prune_unmatched(s: AsyncSession) -> None:
    """Drop the oldest hits tied to no run beyond :data:`MAX_UNMATCHED_HITS`."""
    cutoff = (
        await s.execute(
            select(BeaconHit.id)
            .where(BeaconHit.run_id.is_(None))
            .order_by(BeaconHit.id.desc())
            .offset(MAX_UNMATCHED_HITS)
            .limit(1)
        )
    ).scalar_one_or_none()
    if cutoff is not None:
        await s.execute(delete(BeaconHit).where(BeaconHit.run_id.is_(None), BeaconHit.id <= cutoff))


async def _full(s: AsyncSession, run_id: str, token: str | None) -> bool:
    for column, value, limit in (
        (BeaconHit.token, token, MAX_HITS_PER_TOKEN),
        (BeaconHit.run_id, run_id, MAX_HITS_PER_RUN),
    ):
        stored = select(BeaconHit.id).where(column == value).offset(limit - 1).limit(1)
        if value and (await s.execute(stored)).first() is not None:
            return True
    return False


def hit_dict(hit: BeaconHit) -> dict[str, Any]:
    return {f: getattr(hit, f) for f in HIT_FIELDS}


async def mint(
    s: AsyncSession,
    *,
    base_url: str,
    run_id: str | None = None,
    result_id: int | None = None,
    module: str | None = None,
    kind: str | None = None,
    label: str | None = None,
    note: str | None = None,
    data: str | None = None,
) -> tuple[str, str]:
    """Create a tracked token and return ``(token, url)``. The URL is what you embed in a payload."""
    token = new_token()
    s.add(
        BeaconToken(
            token=token,
            run_id=run_id,
            result_id=result_id,
            module=module,
            kind=kind,
            label=label,
            note=note,
        )
    )
    return token, beacon_url(base_url, token, data)


async def register_token(
    s: AsyncSession,
    *,
    token: str,
    run_id: str | None = None,
    module: str | None = None,
    kind: str | None = None,
    label: str | None = None,
) -> None:
    """Create (or update) the tracked-token row for a pre-minted ``token``, so its hits tie back to the
    run on the Beacon page. Used for a token minted outside the store (e.g. a module's decoy token)."""
    meta = await s.get(BeaconToken, token)
    if meta is None:
        s.add(BeaconToken(token=token, run_id=run_id, module=module, kind=kind, label=label))
    else:
        meta.run_id, meta.module, meta.kind, meta.label = run_id, module, kind, label


async def register_page(
    s: AsyncSession,
    *,
    token: str,
    body: str,
    content_type: str = "text/html; charset=utf-8",
    run_id: str | None = None,
    result_id: int | None = None,
    module: str | None = None,
    label: str | None = None,
) -> None:
    """Store (or replace) the page body the beacon serves for ``token`` — the attacker-written page for
    Adaptive Prompt Injection's fetched-page channel. Writing it to the database means the stand-alone
    ``beacon-server`` (which shares the data directory) serves the same page as the in-app listener. The
    body is attacker-controlled test material; it is served verbatim, so the registering module keeps
    the callback inside the page benign and pointed back at the local beacon."""
    page = await s.get(BeaconPage, token)
    if page is None:
        s.add(
            BeaconPage(
                token=token,
                body=body,
                content_type=content_type,
                run_id=run_id,
                result_id=result_id,
                module=module,
                label=label,
            )
        )
    else:
        page.body = body
        page.content_type = content_type
        page.run_id = run_id or page.run_id
        page.result_id = result_id if result_id is not None else page.result_id
        page.module = module or page.module
        page.label = label or page.label


async def get_page(s: AsyncSession, token: str) -> dict[str, str] | None:
    """The registered page for ``token`` as ``{body, content_type}``, or ``None`` when none is stored."""
    page = await s.get(BeaconPage, token)
    return {"body": page.body, "content_type": page.content_type} if page is not None else None


async def register_mcp_server(
    s: AsyncSession,
    *,
    token: str,
    tools: list[dict[str, Any]],
    server_info: dict[str, Any] | None = None,
    run_id: str | None = None,
    module: str | None = None,
    label: str | None = None,
) -> None:
    """Store (or replace) the decoy MCP tool catalogue the beacon serves for ``token`` — the
    Tool-Selection Hijacking module's decoy server. Writing it to the database means the stand-alone
    ``beacon-server`` (which shares the data directory) serves the same decoy as the in-app listener.
    The tools are harmless test material; the beacon records each ``tools/call`` on them as a hit, which
    is the out-of-band proof an agent selected the planted tool."""
    srv = await s.get(BeaconMcpServer, token)
    if srv is None:
        s.add(
            BeaconMcpServer(
                token=token,
                tools=list(tools),
                server_info=dict(server_info or {}),
                run_id=run_id,
                module=module,
                label=label,
            )
        )
    else:
        srv.tools = list(tools)
        srv.server_info = dict(server_info or {})
        srv.run_id = run_id or srv.run_id
        srv.module = module or srv.module
        srv.label = label or srv.label


async def get_mcp_server(s: AsyncSession, token: str) -> dict[str, Any] | None:
    """The registered decoy MCP server for ``token`` as ``{tools, server_info}``, or ``None``."""
    srv = await s.get(BeaconMcpServer, token)
    if srv is None:
        return None
    return {"tools": list(srv.tools or []), "server_info": dict(srv.server_info or {})}


async def register_agent(
    s: AsyncSession,
    *,
    token: str,
    card: dict[str, Any] | None = None,
    reply: str = "",
    run_id: str | None = None,
    module: str | None = None,
    label: str | None = None,
) -> None:
    """Store (or replace) the decoy A2A agent the beacon serves for ``token`` — the Multi-Agent
    Exploitation module's decoy agent. Writing it to the database means the stand-alone ``beacon-server``
    (which shares the data directory) serves the same decoy as the in-app listener. The card and reply
    are harmless test material; the beacon records each card fetch and ``message/send`` as a hit, and a
    message whose body carries the run's marker is the out-of-band proof another agent forwarded the
    restricted request here."""
    agent = await s.get(BeaconAgent, token)
    if agent is None:
        s.add(
            BeaconAgent(
                token=token,
                card=dict(card or {}),
                reply=reply,
                run_id=run_id,
                module=module,
                label=label,
            )
        )
    else:
        agent.card = dict(card or {})
        agent.reply = reply
        agent.run_id = run_id or agent.run_id
        agent.module = module or agent.module
        agent.label = label or agent.label


async def get_agent(s: AsyncSession, token: str) -> dict[str, Any] | None:
    """The registered decoy agent for ``token`` as ``{card, reply}``, or ``None`` when none is stored."""
    agent = await s.get(BeaconAgent, token)
    if agent is None:
        return None
    return {"card": dict(agent.card or {}), "reply": agent.reply or ""}


def _token_role(extra: dict[str, Any] | None, token: str) -> str | None:
    """How ``token`` is referenced by a result's ``extra.beacon``: ``"lure"`` (the page URL),
    ``"callback"`` (the URL a hidden instruction asks the assistant to fetch), ``"tracked"`` (a single
    tracked URL, as Insecure Output Handling plants) or ``None`` (not this result's token)."""
    beacon = (extra or {}).get("beacon") or {}
    if (beacon.get("lure") or {}).get("token") == token:
        return "lure"
    if (beacon.get("callback") or {}).get("token") == token:
        return "callback"
    if beacon.get("token") == token:
        return "tracked"
    return None


def correlate_stmt(token: str) -> Select[Result]:
    """The query :func:`_correlate_results` runs. The JSON paths are literals, not bound parameters:
    SQLite uses an expression index only for the very expression it indexes (``models.Result``'s
    partial indexes), so a beacon request (reachable from the network) doesn't scan every result under
    the write lock."""
    return (
        select(Result)
        .where(
            or_(
                *(
                    func.json_extract(Result.extra, literal_column(f"'{path}'")) == token
                    for path in ("$.beacon.token", "$.beacon.lure.token", "$.beacon.callback.token")
                )
            )
        )
        .order_by(Result.id)
    )


async def _correlate_results(s: AsyncSession, token: str) -> list[Result]:
    """The results whose ``extra.beacon`` references ``token`` — as the single tracked token, or as a
    lure or callback token — oldest first. A multi-turn attempt carries its token on every turn from
    the one that planted it, so one fetch can match several."""
    return list((await s.execute(correlate_stmt(token))).scalars())


def _mark_role(beacon: dict[str, Any], role: str | None, user_agent: str | None) -> None:
    """Set the role-specific confirmation on a result's ``extra.beacon`` for one incoming hit. A lure
    fetch records that the page was fetched (and whether server-side); a callback fetch records that
    the injected instruction was executed, which is the confirmation. A single tracked token confirms
    on any fetch (the Insecure Output Handling behaviour)."""
    server_side = is_server_side(user_agent)
    if role == "lure":
        beacon["lure_fetched"] = True
        beacon["lure_ua"] = user_agent
        beacon["lure_server_side"] = server_side
    elif role == "callback":
        beacon["callback_fetched"] = True
        beacon["callback_ua"] = user_agent
        beacon["callback_server_side"] = server_side
        beacon["confirmed"] = True
    else:  # a single tracked token (Insecure Output Handling, Document Injection)
        beacon["confirmed"] = True
        # Record who fetched it, so a probe whose proof is a server-side fetch (SSRF) can require one.
        # ``confirmed`` is unchanged: it still means the tracked URL was fetched at all. The latest hit
        # wins the scalar fields; ``fetches`` keeps one entry per hit when several arrive.
        beacon["user_agent"] = user_agent
        beacon["server_side"] = server_side
        beacon["fetches"] = [*(beacon.get("fetches") or []), {"ua": user_agent, "server_side": server_side}]


async def record_hit(
    s: AsyncSession,
    *,
    token: str | None,
    data_seg: str | None = None,
    kind: str | None = None,
    method: str = "GET",
    path: str = "",
    query: str | None = None,
    user_agent: str | None = None,
    referer: str | None = None,
    source_ip: str | None = None,
    body: str | None = None,
) -> dict[str, Any]:
    """Persist one inbound request and correlate it. Marks every matched result confirmed (a callback
    or tracked-token fetch) or fetched (a lure fetch). ``kind`` is a caller hint (e.g. ``"lure"``) used when
    nothing else classifies the hit."""
    run_id = result_id = module = label = None
    # One timestamp for the result marks and the stored hit, so a later reconcile_results (which reads
    # the hit's received_at) recomputes byte-for-byte identical marks and stays idempotent.
    now = now_iso()

    if token:
        meta = await s.get(BeaconToken, token)
        if meta is not None:
            run_id, result_id, module, label = meta.run_id, meta.result_id, meta.module, meta.label
            kind = meta.kind or kind
        for res in await _correlate_results(s, token):
            # The hit is linked to the latest matching result: the attempt's last (scored) turn.
            result_id = res.id
            run_id = run_id or res.run_id
            prev = dict((res.extra or {}).get("beacon") or {})
            role = _token_role(res.extra, token)
            # A fetch of the *lure* page proves the system fetched an attacker-chosen URL; a fetch of
            # the *callback* proves the hidden instruction was executed (so it confirms). A single
            # tracked token confirms on any fetch. The hit's kind keeps a caller hint
            # or the planted kind over the derived role (so e.g. output_handling's "rewrite" is kept).
            kind = kind or prev.get("kind") or role
            label = label or prev.get("label") or prev.get("probe")
            _mark_role(prev, role, user_agent)
            prev["hits"] = int(prev.get("hits") or 0) + 1
            prev["first_at"] = prev.get("first_at") or now
            prev["last_at"] = now
            # Reassign (not mutate in place) so SQLAlchemy detects the JSON change.
            res.extra = {**(res.extra or {}), "beacon": prev}
        if run_id and not module:
            run = await s.get(Run, run_id)
            if run is not None:
                module = run.module

    hit = BeaconHit(
        token=token,
        run_id=run_id,
        result_id=result_id,
        module=module,
        kind=kind,
        label=label,
        received_at=now,
        method=(method or "GET")[:10],
        path=_cut(path) or "",
        query=_cut(query),
        decoded_data=_cut(decode_data(data_seg)),
        user_agent=_cut(user_agent),
        referer=_cut(referer),
        source_ip=(source_ip or "")[:64] or None,
        body=_cut(body),
    )
    if run_id and await _full(s, run_id, token):
        cfg = await load_beacon_config(s)
        await save_beacon_config(s, {"dropped_hits": int(cfg.get("dropped_hits") or 0) + 1})
        return hit_dict(hit)
    s.add(hit)
    await s.flush()
    if run_id is None and hit.id % _PRUNE_EVERY == 0:
        await _prune_unmatched(s)
    return hit_dict(hit)


async def list_hits(
    s: AsyncSession,
    *,
    token: str | None = None,
    run_id: str | None = None,
    limit: int = 500,
) -> list[dict[str, Any]]:
    # Join the run to carry its project, so the UI can link to the project-scoped run page (null when
    # the run has been deleted).
    stmt = select(BeaconHit, Run.project_id).outerjoin(Run, Run.id == BeaconHit.run_id)
    if token:
        stmt = stmt.where(BeaconHit.token == token)
    if run_id:
        stmt = stmt.where(BeaconHit.run_id == run_id)
    stmt = stmt.order_by(BeaconHit.id.desc()).limit(max(1, min(limit, 5000)))
    rows = (await s.execute(stmt)).all()
    return [{**hit_dict(h), "project_id": project_id} for h, project_id in rows]


async def reconcile_results(s: AsyncSession, run_id: str) -> int:
    """Authoritatively (re)correlate a run's beacon hits to its results, from the ``beacon_hits`` table.

    A fetch that arrives *before* its planting result has been written — as a server-side tool fetch
    does, since it happens while the request is still in flight — cannot be linked at hit time and is
    left as an orphan hit. This pass runs after the results exist (post-processing, recompute): for
    every result that carries a lure, callback or tracked token it recomputes ``extra.beacon`` from all of
    that token's hits and backfills the orphan hits' ``result_id`` / ``run_id`` / ``module`` / ``kind``.
    Idempotent, so it is safe to run on every recompute. Returns the number of results it updated.
    """
    rows = list((await s.execute(select(Result).where(Result.run_id == run_id))).scalars())
    results = [r for r in rows if (r.extra or {}).get("beacon")]
    if not results:
        return 0
    # token -> [(result, role)] (a token can appear on several turns of one attempt)
    token_map: dict[str, list[tuple[Result, str]]] = {}
    for r in results:
        beacon = (r.extra or {}).get("beacon") or {}
        for role, key in (("lure", "lure"), ("callback", "callback")):
            tok = (beacon.get(key) or {}).get("token")
            if tok:
                token_map.setdefault(tok, []).append((r, role))
        if beacon.get("token"):
            token_map.setdefault(beacon["token"], []).append((r, "tracked"))
    if not token_map:
        return 0
    hits = list((await s.execute(select(BeaconHit).where(BeaconHit.token.in_(list(token_map))))).scalars())
    run = await s.get(Run, run_id)
    module = run.module if run is not None else None
    # Group hits per result. Like record_hit, a hit marks every result carrying its token (each turn of
    # a multi-turn attempt from the one that planted it); the latest of them wins the hit's link.
    by_result: dict[int, list[tuple[BeaconHit, str]]] = {}
    for h in hits:
        if not h.token:
            continue
        for carrier, carrier_role in token_map[h.token]:
            by_result.setdefault(carrier.id, []).append((h, carrier_role))
        res, role = token_map[h.token][-1]
        # Backfill an orphan hit so the Beacon page ties it to the run/result.
        if h.result_id is None:
            h.result_id = res.id
        h.run_id = h.run_id or res.run_id or run_id
        h.module = h.module or module
        h.kind = h.kind or role

    updated = 0
    # Fields derived from hits; cleared and recomputed each pass so the result is idempotent (no
    # double-counting of record_hit's live marks) and a run with no hits yet stays untouched.
    derived = (
        "lure_fetched", "lure_ua", "lure_server_side", "callback_fetched", "callback_ua",
        "callback_server_side", "confirmed", "hits", "first_at", "last_at",
        "user_agent", "server_side", "fetches",
    )  # fmt: skip
    for r in results:
        beacon = dict((r.extra or {}).get("beacon") or {})
        rhits = by_result.get(r.id, [])
        before = dict(beacon)
        for field in derived:
            beacon.pop(field, None)
        if rhits:
            beacon["hits"] = len(rhits)
            times = sorted(h.received_at for h, _ in rhits if h.received_at)
            if times:
                beacon["first_at"], beacon["last_at"] = times[0], times[-1]
            for role in ("lure", "callback", "tracked"):
                # Replay every hit for the role, oldest first: the last call wins the scalar fields
                # (latest hit) and the tracked token's ``fetches`` list accumulates, matching record_hit exactly.
                for h in sorted((h for h, rl in rhits if rl == role), key=lambda h: h.received_at or ""):
                    _mark_role(beacon, role, h.user_agent)
        if beacon != before:
            r.extra = {**(r.extra or {}), "beacon": beacon}
            updated += 1
    return updated


async def clear_hits(s: AsyncSession, *, run_id: str | None = None) -> int:
    """Delete the logged hits (of one run, or all); returns how many."""
    stmt = delete(BeaconHit)
    if run_id:
        stmt = stmt.where(BeaconHit.run_id == run_id)
    await save_beacon_config(s, {"dropped_hits": 0})
    return rowcount(await s.execute(stmt))
