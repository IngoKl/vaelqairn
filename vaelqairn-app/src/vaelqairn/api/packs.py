"""Test data packs: list the built-in packs, install one as an editable prompt set, and update an
installed copy in place when the pack has grown (only a copy nobody edited; ``prompts/pack_copies.py``)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select

from vaelqairn import registry
from vaelqairn.api.deps import AppState, bad_request, not_found, state
from vaelqairn.models import PromptSet
from vaelqairn.packs import load_pack, pack_category, pack_ids
from vaelqairn.prompts.pack_copies import (
    content_fingerprint,
    copy_state,
    latest_fingerprint,
    pack_content,
    set_fingerprint,
)
from vaelqairn.prompts.sets import PromptSetError, apply_prompts, create_prompt_set, merge_variables
from vaelqairn.schemas import PromptIn, PromptSetOut, Strict
from vaelqairn.serialize import prompt_set_dict

router = APIRouter(prefix="/packs", tags=["packs"])


def _pack_tag(pack_id: str) -> str:
    return f"pack:{pack_id}"


@router.get("")
async def list_packs(st: AppState = Depends(state)) -> list[dict[str, Any]]:
    """Every built-in pack with its installed copies; each copy says whether the pack has newer content
    (``update_available``), whether the copy was edited since it was installed (``edited``, ``null``
    when unknown) and so whether it can be updated in place (``updatable``)."""
    async with st.db.session() as s:
        heads = (await s.execute(select(PromptSet.id, PromptSet.tags))).all()
        copy_ids = [i for i, tags in heads if any(str(t).startswith("pack:") for t in tags or [])]
        copies = (
            (await s.execute(select(PromptSet).where(PromptSet.id.in_(copy_ids)))).scalars().all()
            if copy_ids
            else []
        )
        current = {c.id: (c.name, c.tags or [], c.pack_fingerprint, set_fingerprint(c)) for c in copies}
    out = []
    for pid in pack_ids():
        data = load_pack(pid)
        latest = latest_fingerprint(pid)
        installed = []
        for set_id, (name, tags, recorded, now) in current.items():
            if _pack_tag(pid) not in tags:
                continue
            cs = copy_state(recorded, now, latest)
            installed.append(
                {
                    "id": set_id,
                    "name": name,
                    "update_available": cs.update_available,
                    "edited": cs.edited,
                    "updatable": cs.updatable,
                }
            )
        out.append(
            {
                "id": pid,
                "category": pack_category(pid),
                "name": data["name"],
                "description": data.get("description", ""),
                "source": data.get("source", ""),
                "references": data.get("references", []),
                "prompt_count": len(data["prompts"]),
                #: A benchmark pack (tagged ``benchmark``): listed on the Benchmarks page, not with the
                #: test data packs.
                "benchmark": "benchmark" in (data.get("tags") or []),
                "modules": [
                    m.id
                    for m in registry.MODULES.values()
                    if pid in (getattr(m, "pack", None), *getattr(m, "extra_packs", ()))
                ],
                "installed": installed,
                "update_available": any(i["update_available"] for i in installed),
            }
        )
    return out


@router.post("/{pack_id}/install", response_model=PromptSetOut)
async def install_pack(pack_id: str, st: AppState = Depends(state)) -> PromptSetOut:
    """Copy a built-in pack into an ordinary, editable prompt set (tagged ``pack:<id>``), recording the
    fingerprint of the content it was installed with."""
    if pack_id not in pack_ids():
        raise not_found("Pack not found")
    body = pack_content(pack_id)
    async with st.db.write() as s:
        try:
            ps = await create_prompt_set(s, body)
        except PromptSetError as e:
            raise bad_request(str(e)) from e
        ps.pack_fingerprint = set_fingerprint(ps)
        return PromptSetOut(**prompt_set_dict(ps, with_prompts=True))


class PackUpdateIn(Strict):
    #: The installed copy to update.
    set_id: str


@router.post("/{pack_id}/update", response_model=PromptSetOut)
async def update_pack_copy(pack_id: str, body: PackUpdateIn, st: AppState = Depends(state)) -> PromptSetOut:
    """Replace an installed, unedited copy's prompts, variables and description with the pack's current
    content. The set keeps its id (runs and links stay valid), name, tags and eligible modules. An edited
    copy (or one installed before fingerprints were recorded and now different) is refused: install the
    pack as a new copy instead, so no edit is ever overwritten."""
    if pack_id not in pack_ids():
        raise not_found("Pack not found")
    fresh = pack_content(pack_id)
    latest = content_fingerprint(fresh)
    async with st.db.write() as s:
        ps = await s.get(PromptSet, body.set_id)
        if ps is None or _pack_tag(pack_id) not in (ps.tags or []):
            raise not_found("No installed copy of this pack with that id")
        cs = copy_state(ps.pack_fingerprint, set_fingerprint(ps), latest)
        if not cs.update_available:
            raise HTTPException(status_code=409, detail="This copy already has the pack's current content")
        if not cs.updatable:
            raise HTTPException(
                status_code=409,
                detail="This copy was edited since it was installed (or was installed by an older version, so "
                "edits can't be ruled out). Install the pack as a new copy instead; your copy stays as it is.",
            )
        ps.description = fresh.description
        # Tags the user added stay; tags the new pack version brings are added.
        tags: list[str] = [*(ps.tags or []), *fresh.tags]
        ps.tags = list(dict.fromkeys(tags))
        apply_prompts(ps, [PromptIn(**p.model_dump(exclude={"id"})) for p in fresh.prompts or []])
        ps.variables = merge_variables([v.model_dump() for v in fresh.variables], ps.prompts)
        ps.pack_fingerprint = set_fingerprint(ps)
        await s.flush()
        return PromptSetOut(**prompt_set_dict(ps, with_prompts=True))
