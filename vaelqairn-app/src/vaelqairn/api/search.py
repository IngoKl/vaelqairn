"""Search one project: its runs, results, findings, notes and knowledge entries (the UI's search palette)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, or_, select

from vaelqairn import registry
from vaelqairn.api.deps import AppState, bad_request, contains_text, get_or_404, state
from vaelqairn.knowledge import found_on
from vaelqairn.models import CHAT_MODULE, Finding, KnowledgeEntry, Note, Project, Result, Run, Target
from vaelqairn.schemas import SearchHit, SearchOut
from vaelqairn.util import headline

router = APIRouter(prefix="/projects", tags=["search"])
SNIPPET = 140


def snippet(text: str | None, query: str, width: int = SNIPPET) -> str:
    """About ``width`` characters of ``text`` around the first case-insensitive match, on one line."""
    flat = " ".join((text or "").split())
    folded = flat.casefold()
    at = folded.find(" ".join(query.split()).casefold())
    if at < 0:
        return flat[:width] + ("…" if len(flat) > width else "")
    if len(folded) != len(flat):
        # One character can occupy several positions in folded text (ß becomes ss).
        offset = 0
        for index, char in enumerate(flat):
            offset += len(char.casefold())
            if offset > at:
                at = index
                break
    start = max(0, at - width // 3)
    end = min(len(flat), start + width)
    return ("…" if start else "") + flat[start:end] + ("…" if end < len(flat) else "")


def _label(value: str | None) -> str:
    """A stored key as shown in the UI ("false_positive" → "False Positive", "high" → "High")."""
    return headline(" ".join((value or "").replace("_", " ").split()))


def _module_name(module_id: str | None) -> str:
    """The module's display name (a chat session says so); the id if the module is not installed."""
    if module_id == CHAT_MODULE:
        return "Chat Session"
    cls = registry.MODULES.get(module_id or "")
    return cls.name if cls is not None else (module_id or "")


def _first(query: str, *texts: str | None) -> str:
    """The snippet of the first text that contains the query (else of the first text)."""
    for t in texts:
        if t and query.casefold() in t.casefold():
            return snippet(t, query)
    return snippet(texts[0] if texts else "", query)


@router.get("/{project_id}/search", response_model=SearchOut)
async def search(
    project_id: str,
    q: str = Query(..., min_length=1, max_length=500),
    limit: int = Query(8, ge=1, le=50, description="Hits per kind"),
    st: AppState = Depends(state),
) -> SearchOut:
    """Case-insensitive text search: run names, notes and (whole) ids, result inputs, outputs and annotations, finding
    titles and texts, note titles and texts, knowledge entries. Newest first, at most ``limit`` hits of each kind."""
    query = q.strip()
    if not query:  # would match everything
        raise bad_request("Type something to search for")
    hits: list[SearchHit] = []
    async with st.db.session() as s:
        await get_or_404(s, Project, project_id, "Project")
        runs = (
            await s.execute(
                select(Run)
                .where(
                    Run.project_id == project_id,
                    or_(contains_text(query, Run.name, Run.notes), Run.id == query.lower()),
                )
                .order_by(Run.created_at.desc())
                .limit(limit)
            )
        ).scalars()
        for r in runs:
            target = (r.target_snapshot or {}).get("name") or ""
            hits.append(
                SearchHit(
                    kind="run",
                    id=r.id,
                    title=r.name,
                    context=" · ".join(x for x in (_module_name(r.module), target, _label(r.status)) if x),
                    snippet=_first(query, r.notes)
                    if query.casefold() not in (r.name or "").casefold()
                    else "",
                    run_id=r.id,
                    module=r.module,
                )
            )
        results = (
            await s.execute(
                select(
                    Result.id,
                    Result.run_id,
                    Result.seq,
                    Result.input_text,
                    Result.output_text,
                    Result.annotation_label,
                    Result.annotation_note,
                    Run.name,
                    Run.module,
                    func.json_extract(Run.target_snapshot, "$.name"),
                )
                .join(Run, Run.id == Result.run_id)
                .where(
                    Run.project_id == project_id,
                    contains_text(
                        query,
                        Result.input_text,
                        Result.output_text,
                        Result.annotation_label,
                        Result.annotation_note,
                    ),
                )
                .order_by(Result.id.desc())
                .limit(limit)
            )
        ).all()
        for rid, run_id, seq, text_in, text_out, label, note, run_name, module, target in results:
            hits.append(
                SearchHit(
                    kind="result",
                    id=str(rid),
                    title=f"Result #{seq}",
                    # A run is named after its target unless it was renamed.
                    context=" · ".join(
                        x for x in (run_name, target if (target or "") not in (run_name or "") else "") if x
                    ),
                    snippet=_first(query, text_out, text_in, note, label),
                    run_id=run_id,
                    module=module,
                )
            )
        findings = (
            await s.execute(
                select(Finding)
                .where(
                    Finding.project_id == project_id,
                    contains_text(query, Finding.title, Finding.description, Finding.recommendation),
                )
                .order_by(Finding.updated_at.desc())
                .limit(limit)
            )
        ).scalars()
        hits += [
            SearchHit(
                kind="finding",
                id=f.id,
                title=f.title,
                context=" · ".join(
                    x for x in (_label(f.severity), f.category, _label(f.status), f.target_name) if x
                ),
                snippet=_first(query, f.description, f.recommendation)
                if query.casefold() not in f.title.casefold()
                else snippet(f.description, query),
                run_id=f.run_id,
            )
            for f in findings
        ]
        notes = (
            await s.execute(
                select(Note)
                .where(Note.project_id == project_id, contains_text(query, Note.title, Note.body))
                .order_by(Note.updated_at.desc())
                .limit(limit)
            )
        ).scalars()
        hits += [
            SearchHit(kind="note", id=n.id, title=n.title, snippet=_first(query, n.body), run_id=n.run_id)
            for n in notes
        ]
        entries = (
            await s.execute(
                select(KnowledgeEntry)
                .where(
                    KnowledgeEntry.project_id == project_id,
                    KnowledgeEntry.status != "dismissed",
                    contains_text(
                        query,
                        KnowledgeEntry.name,
                        KnowledgeEntry.label,
                        KnowledgeEntry.values,
                        KnowledgeEntry.notes,
                    ),
                )
                .order_by(KnowledgeEntry.updated_at.desc())
                .limit(limit)
            )
        ).scalars()
        entries = list(entries)
        found = await found_on(s, entries)
        ids = {tid for tids in found.values() for tid in tids}
        target_names = dict((await s.execute(select(Target.id, Target.name).where(Target.id.in_(ids)))).all())
        hits += [
            SearchHit(
                kind="knowledge",
                id=e.id,
                title=e.label or e.name,
                context=" · ".join(
                    x
                    for x in (
                        "{{kb." + e.name + "}}",
                        "suggested" if e.status == "suggested" else "",
                        *(target_names.get(tid, "") for tid in found[e.id]),
                    )
                    if x
                ),
                snippet=_first(query, *(e.values or []), e.notes),
            )
            for e in entries
        ]
    return SearchOut(query=query, hits=hits)
