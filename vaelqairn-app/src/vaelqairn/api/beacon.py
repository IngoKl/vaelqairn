"""Beacon API: the config to embed, control of the in-app listener, and the correlated hits it logs."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field

from vaelqairn.api.deps import AppState, bad_request, state
from vaelqairn.beacon.config import (
    DEFAULT_HOST,
    DEFAULT_PORT,
    base_url_of,
    explicit_base_url,
    host_problem,
    listener_address,
    load_beacon_config,
    save_beacon_config,
)
from vaelqairn.beacon.manager import BeaconError, BeaconManager
from vaelqairn.beacon.store import clear_hits, list_hits
from vaelqairn.schemas import Strict

router = APIRouter(prefix="/beacon", tags=["beacon"])


def beacon_manager(request: Request) -> BeaconManager:
    return request.app.state.beacon


def _effective_url(cfg: dict[str, Any], mgr: BeaconManager) -> str:
    """The URL embedded in payloads: an explicit ``base_url`` wins; otherwise the running listener's
    address; otherwise the configured ``host:port``."""
    if explicit := explicit_base_url(cfg):
        return explicit
    status = mgr.status()
    if status["running"] and status["listener_url"]:
        return status["listener_url"]
    return base_url_of(cfg)


class BeaconConfig(BaseModel):
    enabled: bool = False
    host: str = Field(default=DEFAULT_HOST, description="Bind address the beacon server listens on")
    port: int = Field(default=DEFAULT_PORT, ge=1, le=65535)
    base_url: str = Field(
        default="", description="URL embedded in payloads (leave empty to derive http://host:port)"
    )


class BeaconConfigOut(BeaconConfig):
    #: The effective URL to embed (``base_url`` or the derived ``http://host:port``).
    effective_base_url: str = ""


class BeaconStartIn(Strict):
    host: str | None = Field(
        default=None, description="Bind address; falls back to the saved config, then 127.0.0.1"
    )
    port: int | None = Field(
        default=None, ge=1, le=65535, description="Port; falls back to the saved config, then 8799"
    )


class BeaconStatusOut(BaseModel):
    """Live state of the in-app listener, plus the URL that would be embedded and the autostart flag."""

    running: bool
    host: str | None = None
    port: int | None = None
    started_at: str | None = None
    listener_url: str | None = None
    error: str | None = None
    effective_base_url: str = ""
    autostart: bool = False
    #: Hits of runs that were received but not stored (``beacon.store.MAX_HITS_PER_TOKEN``).
    dropped_hits: int = 0


class AutostartIn(Strict):
    autostart: bool


async def _status_out(st: AppState, mgr: BeaconManager) -> BeaconStatusOut:
    async with st.db.session() as s:
        cfg = await load_beacon_config(s)
    return BeaconStatusOut(
        **mgr.status(),
        effective_base_url=_effective_url(cfg, mgr),
        autostart=bool(cfg.get("autostart")),
        dropped_hits=int(cfg.get("dropped_hits") or 0),
    )


class BeaconHitOut(BaseModel):
    id: int
    token: str | None = None
    run_id: str | None = None
    project_id: str | None = None
    result_id: int | None = None
    module: str | None = None
    kind: str | None = None
    label: str | None = None
    received_at: str
    method: str
    path: str
    query: str | None = None
    decoded_data: str | None = None
    user_agent: str | None = None
    referer: str | None = None
    source_ip: str | None = None
    body: str | None = None


@router.get("/config", response_model=BeaconConfigOut)
async def get_config(st: AppState = Depends(state)) -> BeaconConfigOut:
    async with st.db.session() as s:
        cfg = await load_beacon_config(s)
    return BeaconConfigOut(
        **{k: cfg[k] for k in BeaconConfig.model_fields}, effective_base_url=base_url_of(cfg)
    )


@router.put("/config", response_model=BeaconConfigOut)
async def put_config(body: BeaconConfig, st: AppState = Depends(state)) -> BeaconConfigOut:
    # A base URL is embedded in payloads as ``<base>/b/<token>``: without a scheme and host nothing could
    # fetch it, and every probe would silently fail to call back.
    base = body.base_url.strip()
    if base and (urlsplit(base).scheme not in ("http", "https") or not urlsplit(base).netloc):
        raise bad_request("The base URL must start with http:// or https:// and name a host")
    # Only the fields sent: a partial update (e.g. just ``base_url``) keeps the rest as saved. The URL is
    # stored as checked (trimmed): payloads embed it verbatim.
    changes = body.model_dump(exclude_unset=True)
    if problem := host_problem(changes.get("host", "")):
        raise bad_request(problem)
    if "base_url" in changes:
        changes["base_url"] = base
    async with st.db.write() as s:
        saved = await save_beacon_config(s, changes)
    return BeaconConfigOut(
        **{k: saved[k] for k in BeaconConfig.model_fields}, effective_base_url=base_url_of(saved)
    )


@router.get("/status", response_model=BeaconStatusOut)
async def get_status(
    st: AppState = Depends(state), mgr: BeaconManager = Depends(beacon_manager)
) -> BeaconStatusOut:
    return await _status_out(st, mgr)


@router.post("/start", response_model=BeaconStatusOut)
async def start_beacon(
    body: BeaconStartIn, st: AppState = Depends(state), mgr: BeaconManager = Depends(beacon_manager)
) -> BeaconStatusOut:
    async with st.db.session() as s:
        cfg = await load_beacon_config(s)
    host, port = listener_address(cfg, body.host, body.port)
    if problem := host_problem(host):
        raise bad_request(problem)
    try:
        await mgr.start(host, port)
    except BeaconError as e:
        raise bad_request(str(e)) from e
    # Persist the listener's address and enable embedding, so runs pick up the running listener.
    async with st.db.write() as s:
        await save_beacon_config(s, {"host": host, "port": port, "enabled": True})
    return await _status_out(st, mgr)


@router.post("/stop", response_model=BeaconStatusOut)
async def stop_beacon(
    st: AppState = Depends(state), mgr: BeaconManager = Depends(beacon_manager)
) -> BeaconStatusOut:
    await mgr.stop()
    async with st.db.write() as s:
        await save_beacon_config(s, {"enabled": False})
    return await _status_out(st, mgr)


@router.put("/autostart", response_model=BeaconStatusOut)
async def set_autostart(
    body: AutostartIn, st: AppState = Depends(state), mgr: BeaconManager = Depends(beacon_manager)
) -> BeaconStatusOut:
    async with st.db.write() as s:
        await save_beacon_config(s, {"autostart": body.autostart})
    return await _status_out(st, mgr)


@router.get("/hits", response_model=list[BeaconHitOut])
async def get_hits(
    token: str | None = None,
    run_id: str | None = None,
    limit: int = Query(500, ge=1, le=5000),
    st: AppState = Depends(state),
) -> list[BeaconHitOut]:
    async with st.db.session() as s:
        hits = await list_hits(s, token=token, run_id=run_id, limit=limit)
    return [BeaconHitOut(**h) for h in hits]


@router.delete("/hits")
async def delete_hits(run_id: str | None = None, st: AppState = Depends(state)) -> dict[str, object]:
    async with st.db.write() as s:
        deleted = await clear_hits(s, run_id=run_id)
    return {"ok": True, "deleted": deleted}
