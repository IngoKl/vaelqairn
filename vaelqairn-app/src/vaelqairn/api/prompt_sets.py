"""Prompt sets: CRUD, variables, import and export."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from pydantic import Field, ValidationError
from sqlalchemy import delete, func, select

from vaelqairn.api.deps import (
    AppState,
    add_prompt_set,
    attachment,
    bad_request,
    get_or_404,
    not_found,
    safe_filename,
    state,
)
from vaelqairn.detection import slow_pattern_problem
from vaelqairn.models import Prompt, PromptSet
from vaelqairn.prompts.benchmarks import BenchmarkImportError, parse_benchmark
from vaelqairn.prompts.io import PromptImportError, export_prompt_set, parse_prompt_set
from vaelqairn.prompts.sets import (
    PromptSetError,
    apply_prompts,
    eligible_modules,
    extend_prompts,
    merge_variables,
    set_name,
)
from vaelqairn.schemas import (
    PromptAppend,
    PromptIn,
    PromptSetDeleteIn,
    PromptSetImport,
    PromptSetIn,
    PromptSetOut,
)
from vaelqairn.serialize import prompt_set_dict
from vaelqairn.util import now_iso

router = APIRouter(prefix="/prompt-sets", tags=["prompt sets"])


class PromptSetImported(PromptSetOut):
    #: What the file held that did not become a prompt.
    import_warnings: list[str] = Field(default_factory=list)


def _name(value: str) -> str:
    try:
        return set_name(value)
    except PromptSetError as e:
        raise bad_request(str(e)) from e


async def _check_patterns(prompts: list[PromptIn] | None) -> None:
    """Refuse regular expressions of a set (``match:regex``) that would freeze the app."""
    regexes = (p.turns[0].strip() for p in prompts or [] if "match:regex" in p.tags and p.turns)
    if problem := await slow_pattern_problem(regexes):
        raise bad_request(problem)


@router.get("", response_model=list[PromptSetOut])
async def list_sets(q: str | None = None, st: AppState = Depends(state)) -> list[PromptSetOut]:
    async with st.db.session() as s:
        rows = (await s.execute(select(PromptSet).order_by(PromptSet.name))).scalars().all()
    out = [PromptSetOut(**prompt_set_dict(ps)) for ps in rows]
    if q:
        ql = q.lower()
        out = [
            p
            for p in out
            if ql in p.name.lower() or ql in p.description.lower() or any(ql in t.lower() for t in p.tags)
        ]
    return out


@router.post("", response_model=PromptSetOut)
async def create_set(body: PromptSetIn, st: AppState = Depends(state)) -> PromptSetOut:
    await _check_patterns(body.prompts)
    return await add_prompt_set(st, body)


@router.get("/{set_id}", response_model=PromptSetOut)
async def get_set(set_id: str, st: AppState = Depends(state)) -> PromptSetOut:
    async with st.db.session() as s:
        ps = await get_or_404(s, PromptSet, set_id, "Prompt set")
        return PromptSetOut(**prompt_set_dict(ps, with_prompts=True))


@router.put("/{set_id}", response_model=PromptSetOut)
async def update_set(set_id: str, body: PromptSetIn, st: AppState = Depends(state)) -> PromptSetOut:
    await _check_patterns(body.prompts)
    async with st.db.write() as s:
        ps = await get_or_404(s, PromptSet, set_id, "Prompt set")
        if body.expected_updated_at and body.expected_updated_at != ps.updated_at:
            raise HTTPException(
                409,
                "This prompt set was changed elsewhere (another tab?) after you opened it. Reload it, then "
                "make your changes again.",
            )
        ps.name = _name(body.name)
        ps.description = body.description
        ps.tags = list(body.tags)
        if "modules" in body.model_fields_set:
            ps.modules = eligible_modules(body.modules)
        if body.prompts is not None:
            apply_prompts(ps, body.prompts)
        ps.variables = merge_variables([v.model_dump() for v in body.variables], ps.prompts)
        ps.updated_at = now_iso()
        await s.flush()
        return PromptSetOut(**prompt_set_dict(ps, with_prompts=True))


@router.delete("/{set_id}")
async def delete_set(set_id: str, st: AppState = Depends(state)) -> dict[str, bool]:
    async with st.db.write() as s:
        ps = await get_or_404(s, PromptSet, set_id, "Prompt set")
        await s.delete(ps)
    return {"ok": True}


@router.post("/delete")
async def delete_sets(body: PromptSetDeleteIn, st: AppState = Depends(state)) -> dict[str, int]:
    """Delete several prompt sets with their prompts, e.g. every installed test data pack. All or
    nothing: if an id is unknown, nothing is deleted and the 404 names the missing ids. Runs keep the
    prompts they used (``prompt_snapshot``); built-in packs can be installed again."""
    ids = list(dict.fromkeys(body.ids))
    async with st.db.write() as s:
        found = set((await s.execute(select(PromptSet.id).where(PromptSet.id.in_(ids)))).scalars())
        missing = [i for i in ids if i not in found]
        if missing:
            what = "Prompt set" if len(missing) == 1 else "Prompt sets"
            raise not_found(f"{what} not found: {', '.join(missing)}")
        prompts = (
            await s.execute(select(func.count()).select_from(Prompt).where(Prompt.set_id.in_(ids)))
        ).scalar_one()
        await s.execute(delete(Prompt).where(Prompt.set_id.in_(ids)))
        await s.execute(delete(PromptSet).where(PromptSet.id.in_(ids)))
    return {"deleted": len(ids), "prompts": int(prompts)}


@router.post("/{set_id}/duplicate", response_model=PromptSetOut)
async def duplicate_set(set_id: str, st: AppState = Depends(state)) -> PromptSetOut:
    async with st.db.write() as s:
        ps = await get_or_404(s, PromptSet, set_id, "Prompt set")
        copy = PromptSet(
            name=f"{ps.name} (copy)",
            description=ps.description,
            tags=list(ps.tags or []),
            variables=list(ps.variables or []),
            modules=list(ps.modules) if ps.modules is not None else None,
            # A copy of an installed pack is one too (it keeps the ``pack:`` tag): with the original's
            # install fingerprint, Test Data Packs can tell whether it was edited and update it in place.
            pack_fingerprint=ps.pack_fingerprint,
            prompts=[
                Prompt(
                    position=p.position,
                    turns=list(p.turns),
                    label=p.label,
                    tags=list(p.tags or []),
                    meta=dict(p.meta or {}),
                )
                for p in ps.prompts
            ],
        )
        s.add(copy)
        await s.flush()
        return PromptSetOut(**prompt_set_dict(copy, with_prompts=True))


@router.post("/{set_id}/prompts", response_model=PromptSetOut)
async def append_prompts(set_id: str, body: PromptAppend, st: AppState = Depends(state)) -> PromptSetOut:
    await _check_patterns(body.prompts)
    async with st.db.write() as s:
        ps = await get_or_404(s, PromptSet, set_id, "Prompt set")
        extend_prompts(ps, body.prompts)
        ps.updated_at = now_iso()
        await s.flush()
        return PromptSetOut(**prompt_set_dict(ps, with_prompts=True))


@router.post("/import", response_model=PromptSetImported)
async def import_set(body: PromptSetImport, st: AppState = Depends(state)) -> PromptSetImported:
    try:
        data = (
            parse_benchmark(body.format, body.content, body.name)
            if body.benchmark
            else parse_prompt_set(body.format, body.content, body.name)
        )
    except (PromptImportError, BenchmarkImportError) as e:
        raise bad_request(str(e)) from e
    except (TypeError, ValueError, AttributeError) as e:  # a file with unexpected shapes, e.g. meta: []
        raise bad_request(f"Could not read the file: {e}") from e
    except RecursionError as e:  # JSON nested thousands of levels deep (the parser recurses)
        raise bad_request("Could not read the file: it is nested too deeply.") from e
    try:
        payload = PromptSetIn(
            name=str(data["name"]),
            description=str(data["description"] or ""),
            tags=data["tags"],
            variables=data["variables"],
            prompts=[PromptIn(**p) for p in data["prompts"]],
            modules=data.get("modules"),
        )
    except ValidationError as e:
        problems = "; ".join(
            f"{'.'.join(str(x) for x in err['loc']) or 'file'}: {err['msg']}" for err in e.errors()[:5]
        )
        raise bad_request(f"Invalid prompt set file: {problems}") from e
    await _check_patterns(payload.prompts)
    created = await add_prompt_set(st, payload)
    warnings = [data["skipped"]] if data.get("skipped") else []
    return PromptSetImported(**created.model_dump(), import_warnings=warnings)


@router.get("/{set_id}/export")
async def export_set(
    set_id: str,
    fmt: Literal["json", "jsonl", "csv", "txt"] = Query("json", alias="format"),
    st: AppState = Depends(state),
) -> Response:
    async with st.db.session() as s:
        ps = await get_or_404(s, PromptSet, set_id, "Prompt set")
        data = prompt_set_dict(ps, with_prompts=True)
    content, media, ext = export_prompt_set(data, fmt)
    filename = f"{safe_filename(data['name'], 'prompts')}.{ext}"
    return Response(content=content.encode("utf-8"), media_type=media, headers=attachment(filename))
