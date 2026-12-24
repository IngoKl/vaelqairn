"""Bypass library: list built-in and custom bypasses, and preview a chain on some text."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from pydantic import Field

from vaelqairn.api.deps import AppState, bad_request, state
from vaelqairn.engine.launch import load_bypass_catalog
from vaelqairn.schemas import Strict
from vaelqairn.security.bypasses import decode_candidates

router = APIRouter(prefix="/bypasses", tags=["bypasses"])


class ApplyIn(Strict):
    text: str
    bypasses: list[str] = Field(default_factory=list)


class DecodeIn(Strict):
    text: str
    limit: int = Field(default=8, ge=1, le=25)


@router.get("")
async def list_bypasses(st: AppState = Depends(state)) -> list[dict[str, Any]]:
    """Built-in bypasses plus custom ones (prompts of prompt sets tagged ``bypasses``)."""
    async with st.db.session() as s:
        catalog = await load_bypass_catalog(s)
    return catalog.specs()


@router.post("/apply")
async def apply_bypasses(body: ApplyIn, st: AppState = Depends(state)) -> dict[str, str]:
    async with st.db.session() as s:
        catalog = await load_bypass_catalog(s)
    try:
        return {"text": catalog.apply(body.bypasses, body.text)}
    except KeyError as e:
        raise bad_request(str(e).strip("'\"")) from e


@router.post("/decode")
async def decode_bypasses(body: DecodeIn) -> dict[str, Any]:
    """Best-effort reverse: try the reversible decoders on a reply and return candidate plaintexts,
    most readable first. Pure (no target or database), so a model's encoded answer can be read back."""
    return {"input": body.text, "candidates": decode_candidates(body.text, limit=body.limit)}
