"""ORM → plain dict conversion used by the API, events and exports."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Sequence
from typing import Any

from sqlalchemy import JSON, Select, case, func, inspect, select, type_coerce
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer
from sqlalchemy.sql.elements import Label

from vaelqairn import registry
from vaelqairn.db import Database
from vaelqairn.detection_settings import settings_of
from vaelqairn.models import (
    ACTIVE_STATUSES,
    CHAT_MODULE,
    LIGHT_RESULT_OPTIONS,
    AutopilotAccount,
    AutopilotSession,
    Finding,
    Note,
    Project,
    ProjectRun,
    Prompt,
    PromptSet,
    Result,
    Run,
)
from vaelqairn.prompts.templating import variables_in
from vaelqairn.scope import scope_of
from vaelqairn.secrets import redact_config
from vaelqairn.surfaces import system_label
from vaelqairn.taxonomy.severity import SEVERITY_RANK

#: Characters of a result's input and output copied into a finding as evidence.
EVIDENCE_CHARS = 20_000


def result_dict(r: Result, *, full: bool = False, keep_embedding: bool = False) -> dict[str, Any]:
    extra = dict(r.extra or {})
    if not keep_embedding:
        extra.pop("embedding", None)
    d: dict[str, Any] = {
        "id": r.id,
        "run_id": r.run_id,
        "seq": r.seq,
        "prompt_id": r.prompt_id,
        "prompt_index": r.prompt_index,
        "case_key": r.case_key,
        "variables": r.variables or {},
        "repetition": r.repetition,
        "conversation_key": r.conversation_key,
        "turn_index": r.turn_index,
        "input_text": r.input_text,
        "output_text": r.output_text,
        "outcome": r.outcome,
        "error_code": r.error_code,
        "error": r.error,
        "http_status": r.http_status,
        "latency_ms": r.latency_ms,
        "ttft_ms": r.ttft_ms,
        "chunk_count": r.chunk_count,
        "tokens_in": r.tokens_in,
        "tokens_out": r.tokens_out,
        "tokens_estimated": bool(r.tokens_estimated),
        "attempts": r.attempts,
        "meta": r.meta or {},
        "extra": extra,
        "started_at": r.started_at,
        "annotation_label": r.annotation_label,
        "annotation_note": r.annotation_note,
        "flagged": bool(r.flagged),
    }
    if full:
        d["request"] = r.request
        d["response_raw"] = r.response_raw
        d["response_headers"] = r.response_headers or {}
    return d


def _redacted_snapshot(snap: dict[str, Any]) -> dict[str, Any]:
    """The target snapshot with its config redacted again when read, so runs stored before a
    redaction rule existed don't expose what it now removes."""
    if not isinstance(snap.get("config"), dict):
        return snap

    def redacted(entry: dict[str, Any]) -> dict[str, Any]:
        cls = registry.CONNECTORS.get(str(entry.get("connector_type")))
        return {**entry, "config": redact_config(entry["config"], cls.Config if cls else None)}

    out = redacted(snap)
    if isinstance(snap.get("surfaces"), list):
        out["surfaces"] = [
            redacted(e) if isinstance(e, dict) and isinstance(e.get("config"), dict) else e
            for e in snap["surfaces"]
        ]
    return out


#: Parts of a run's summary that only its own page shows and that can be large (a table can hold a row
#: per case, the log up to 300 lines): run lists leave them out (``list_columns``).
LIST_OMITS = ("tables", "log")


def list_columns() -> tuple[Label[Any], Label[Any]]:
    """What a list of runs shows from the two large columns it doesn't load: the summary without
    :data:`LIST_OMITS` and the prompt set's name, both read in SQL (a list of runs then never decodes
    tables or prompt snapshots). Select them next to ``Run`` with :data:`LIST_RUN_OPTIONS` and pass them
    to :func:`run_dict` as ``summary`` and ``prompt_set_name``."""
    paths = [f"$.{key}" for key in LIST_OMITS]
    return (
        type_coerce(func.json_remove(Run.summary, *paths), JSON).label("list_summary"),
        func.json_extract(Run.prompt_snapshot, "$.name").label("list_prompt_set_name"),
    )


#: Query options for a list of runs selected with :func:`list_columns`.
LIST_RUN_OPTIONS = (defer(Run.summary), defer(Run.prompt_snapshot, raiseload=True))


def run_dict(
    run: Run,
    *,
    target_name: str | None = None,
    prompt_set_name: str | None = None,
    summary: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """A run for the API. ``summary``: a list's trimmed summary instead of the stored one, given with
    ``prompt_set_name`` (:func:`list_columns`)."""
    snap = _redacted_snapshot(run.target_snapshot or {})
    surface = snap_surface if isinstance(snap_surface := snap.get("surface"), dict) else {}
    name = target_name or snap.get("name")
    if name:  # a run on a surface other than the primary is "Target › Surface" everywhere it is listed
        name = system_label(name, surface.get("label"), bool(surface.get("primary")))
    return {
        "id": run.id,
        "project_id": run.project_id,
        "name": run.name,
        "module": run.module,
        "status": run.status,
        "target_id": run.target_id,
        "target_name": name,
        "surface_id": run.surface_id,
        "surface_name": surface.get("label") or None,
        "surface_kind": surface.get("kind") or None,
        "connector_type": snap.get("connector_type"),
        "target_snapshot": snap,
        "system_info": run.system_info or {},
        "prompt_set_id": run.prompt_set_id,
        "prompt_set_name": prompt_set_name
        if summary is not None
        else (run.prompt_snapshot or {}).get("name"),
        "params": run.params or {},
        "summary": (run.summary if summary is None else summary) or {},
        "tags": run.tags or [],
        "notes": run.notes or "",
        "dismissed_suggestions": run.dismissed_suggestions or [],
        "error": run.error,
        "progress_done": run.progress_done,
        "progress_total": run.progress_total,
        "created_at": run.created_at,
        "started_at": run.started_at,
        "finished_at": run.finished_at,
        "app_version": run.app_version,
    }


def prompt_dict(p: Prompt) -> dict[str, Any]:
    return {
        "id": p.id,
        "position": p.position,
        "turns": list(p.turns or []),
        "label": p.label or "",
        "tags": list(p.tags or []),
        "meta": dict(p.meta or {}),
    }


def prompt_set_dict(ps: PromptSet, *, with_prompts: bool = False) -> dict[str, Any]:
    prompts = list(ps.prompts or [])
    detected: list[str] = []
    for p in prompts:
        for v in variables_in(list(p.turns or [])):
            if v not in detected:
                detected.append(v)
    d: dict[str, Any] = {
        "id": ps.id,
        "name": ps.name,
        "description": ps.description or "",
        "tags": ps.tags or [],
        "variables": ps.variables or [],
        "detected_variables": detected,
        "prompt_count": len(prompts),
        "multi_turn_count": sum(1 for p in prompts if len(p.turns or []) > 1),
        "modules": ps.modules,
        "created_at": ps.created_at,
        "updated_at": ps.updated_at,
        "prompts": [prompt_dict(p) for p in prompts] if with_prompts else None,
    }
    return d


def prompt_snapshot(ps: PromptSet) -> dict[str, Any]:
    return {
        "id": ps.id,
        "name": ps.name,
        "description": ps.description,
        "variables": ps.variables or [],
        "prompts": [prompt_dict(p) for p in ps.prompts],
    }


# --- findings ------------------------------------------------------------------------------------
def finding_dict(f: Finding, run_name: str | None = None) -> dict[str, Any]:
    # A finding just created has none, and touching the unloaded collection would query outside the loop.
    files = [] if "attachments" in inspect(f).unloaded else f.attachments
    return {
        "id": f.id,
        "project_id": f.project_id,
        "title": f.title,
        "severity": f.severity,
        "category": f.category,
        "status": f.status,
        "description": f.description or "",
        "recommendation": f.recommendation or "",
        "run_id": f.run_id,
        "run_name": run_name,
        "target_name": f.target_name,
        "surface_name": f.surface_name,
        "module": f.module,
        "atlas": list(f.atlas or []),
        "agentic": list(f.agentic or []),
        "cvss_vector": f.cvss_vector or "",
        "cvss_score": f.cvss_score,
        "attachments": [
            {
                "id": a.id,
                "filename": a.filename,
                "media_type": a.media_type,
                "size": a.size,
                "sha256": a.sha256,
                "caption": a.caption,
                "created_at": a.created_at,
            }
            for a in files
        ],
        "evidence": list(f.evidence or []),
        "source": f.source,
        "retests": f.retests or [],
        "created_at": f.created_at,
        "updated_at": f.updated_at,
    }


def result_evidence(r: Result) -> dict[str, Any]:
    """A result copied into a finding's evidence (it survives the run being deleted)."""
    text_in, text_out = r.input_text or "", r.output_text or r.error or ""
    return {
        "result_id": r.id,
        "seq": r.seq,  # the number the drawer and the reports call it by
        "run_id": r.run_id,
        "input": text_in[:EVIDENCE_CHARS],
        "output": text_out[:EVIDENCE_CHARS],
        "truncated": len(text_in) > EVIDENCE_CHARS or len(text_out) > EVIDENCE_CHARS,
        "outcome": r.outcome,
        "turn_index": r.turn_index,
        "conversation_key": r.conversation_key,
        "started_at": r.started_at,
    }


def evidence_keys(evidence: list[dict[str, Any]] | None) -> set[tuple[Any, Any]]:
    """The results already copied into a finding, as ``(run id, result id)``. SQLite hands the ids of
    deleted results out again, so the result id alone would take a new result for old evidence."""
    return {(e.get("run_id"), e.get("result_id")) for e in evidence or []}


def by_severity(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Findings most severe first, then oldest first."""
    return sorted(findings, key=lambda f: (SEVERITY_RANK.get(f["severity"], 9), f["created_at"]))


async def project_findings(s: AsyncSession, project_id: str) -> list[dict[str, Any]]:
    """The project's findings. ``via``: "run" when recorded for one of its runs, else "project"."""
    q = (
        select(Finding, Run.name, Run.project_id)
        .outerjoin(Run, Run.id == Finding.run_id)
        .where(Finding.project_id == project_id)
    )
    return by_severity(
        [
            {**finding_dict(f, name), "via": "run" if run_project == project_id else "project"}
            for f, name, run_project in (await s.execute(q)).all()
        ]
    )


# --- projects ------------------------------------------------------------------------------------
def _empty_stats() -> dict[str, Any]:
    return {
        "run_count": 0,
        "chat_count": 0,
        "running_count": 0,
        "finding_count": 0,
        "note_count": 0,
        "created_account_count": 0,
        "findings_by_severity": {},
        "last": [],
    }


async def project_stats(s: AsyncSession, project_id: str | None = None) -> dict[str | None, dict[str, Any]]:
    """Counts and latest activity per project (all projects, or one), in a few grouped queries."""
    is_chat = Run.module == CHAT_MODULE
    runs_q = select(
        Run.project_id,
        func.sum(case((is_chat, 0), else_=1)),
        func.sum(case((is_chat, 1), else_=0)),
        func.sum(case((Run.status.in_(ACTIVE_STATUSES), 1), else_=0)),
        func.max(Run.created_at),
        func.max(Run.finished_at),
    ).group_by(Run.project_id)
    findings_q = select(
        Finding.project_id,
        Finding.severity,
        Finding.status == "false_positive",
        func.count(),
        func.max(Finding.updated_at),
    ).group_by(Finding.project_id, Finding.severity, Finding.status == "false_positive")
    notes_q = select(Note.project_id, func.count(), func.max(Note.updated_at)).group_by(Note.project_id)
    accounts_q = (
        select(AutopilotSession.project_id, func.count())
        .join(AutopilotAccount, AutopilotAccount.session_id == AutopilotSession.id)
        .where(AutopilotAccount.created.is_(True), AutopilotAccount.status == "active")
        .group_by(AutopilotSession.project_id)
    )
    if project_id is not None:
        accounts_q = accounts_q.where(AutopilotSession.project_id == project_id)
        runs_q = runs_q.where(Run.project_id == project_id)
        findings_q = findings_q.where(Finding.project_id == project_id)
        notes_q = notes_q.where(Note.project_id == project_id)
    out: dict[str | None, dict[str, Any]] = {}
    for pid, runs, chats, running, created, finished in (await s.execute(runs_q)).all():
        st = out.setdefault(pid, _empty_stats())
        st.update(run_count=int(runs or 0), chat_count=int(chats or 0), running_count=int(running or 0))
        st["last"] += [created, finished]
    for pid, severity, false_positive, n, updated in (await s.execute(findings_q)).all():
        st = out.setdefault(pid, _empty_stats())
        st["finding_count"] += int(n)
        if not false_positive:
            st["findings_by_severity"][severity] = st["findings_by_severity"].get(severity, 0) + int(n)
        st["last"].append(updated)
    for pid, n, updated in (await s.execute(notes_q)).all():
        st = out.setdefault(pid, _empty_stats())
        st["note_count"] = int(n)
        st["last"].append(updated)
    for pid, n in (await s.execute(accounts_q)).all():
        out.setdefault(pid, _empty_stats())["created_account_count"] = int(n)
    return out


def project_dict(p: Project, stats: dict[str, Any] | None) -> dict[str, Any]:
    """A project with its stats (from :func:`project_stats`), without its report memberships."""
    st = stats or _empty_stats()
    return {
        "id": p.id,
        "name": p.name,
        "description": p.description or "",
        "tags": list(p.tags or []),
        "target_ids": list(p.target_ids or []),
        "canaries": list(p.canaries or []),
        "detection": settings_of(p.detection).model_dump(mode="json"),
        "engagement": dict(p.engagement or {}),
        "scope": scope_of(p.scope).model_dump(),
        "run_count": st["run_count"],
        "chat_count": st["chat_count"],
        "running_count": st["running_count"],
        "finding_count": st["finding_count"],
        "note_count": st["note_count"],
        "created_account_count": st["created_account_count"],
        "findings_by_severity": dict(st["findings_by_severity"]),
        "last_activity_at": max([x for x in (*st["last"], p.updated_at, p.created_at) if x], default=None),
        "created_at": p.created_at,
        "updated_at": p.updated_at,
    }


async def project_memberships(s: AsyncSession, project_id: str) -> list[tuple[ProjectRun, Run]]:
    """The project's runs with their report membership, in report order."""
    rows = await s.execute(
        select(ProjectRun, Run)
        .join(Run, Run.id == ProjectRun.run_id)
        .where(ProjectRun.project_id == project_id, Run.project_id == project_id)
        .order_by(ProjectRun.position, ProjectRun.added_at)
    )
    return [(pr, run) for pr, run in rows.all()]


async def project_view(s: AsyncSession, project_id: str) -> dict[str, Any] | None:
    """The project with its stats and report memberships (``ProjectOut``); ``None`` if it doesn't exist."""
    p = await s.get(Project, project_id)
    if p is None:
        return None
    # Like the run list: the runs' summaries without their tables and log.
    members = await s.execute(
        select(ProjectRun, Run, *list_columns())
        .join(Run, Run.id == ProjectRun.run_id)
        .where(ProjectRun.project_id == project_id, Run.project_id == project_id)
        .order_by(ProjectRun.position, ProjectRun.added_at)
        .options(*LIST_RUN_OPTIONS)
    )
    out = project_dict(p, (await project_stats(s, project_id)).get(project_id))
    out["runs"] = [
        {
            "run": run_dict(run, summary=summary or {}, prompt_set_name=set_name),
            "position": pr.position,
            "added_at": pr.added_at,
            "in_report": bool(pr.in_report),
        }
        for pr, run, summary, set_name in members.all()
    ]
    return out


#: Load options for result listings that don't return the raw traffic (``result_dict(full=False)``).
WITHOUT_TRAFFIC = (*LIGHT_RESULT_OPTIONS, defer(Result.response_headers))
#: Rows turned into objects per step: each step is short enough not to freeze the event loop.
ROW_BATCH = 250


async def scalar_batches(s: AsyncSession, stmt: Select[Any]) -> AsyncIterator[Sequence[Any]]:
    """The scalars of ``stmt`` in batches of :data:`ROW_BATCH`, yielding to the event loop between them
    (``execute().scalars().all()`` builds every object in one go, seconds for a large run)."""
    result = await s.stream(stmt.execution_options(yield_per=ROW_BATCH))
    async for part in result.scalars().partitions(ROW_BATCH):
        yield part
        await asyncio.sleep(0)


async def result_dicts(s: AsyncSession, stmt: Select[Any], *, full: bool = False) -> list[dict[str, Any]]:
    """The results ``stmt`` selects as :func:`result_dict` s."""
    return [result_dict(r, full=full) async for part in scalar_batches(s, stmt) for r in part]


async def run_with_results(
    db: Database, run_id: str, *, limit: int | None = None, full: bool = True
) -> tuple[dict[str, Any], list[dict[str, Any]]] | None:
    """A run and its results, or ``None`` if there is no such run (``limit``: only the first results, e.g.
    for a report sample; ``rd["result_count"]`` always holds the total)."""
    async with db.session() as s:
        run = await s.get(Run, run_id)
        if run is None:
            return None
        rd = run_dict(run)
        rd["prompt_snapshot"] = run.prompt_snapshot
        rd["result_count"] = (
            await s.execute(select(func.count()).select_from(Result).where(Result.run_id == run_id))
        ).scalar_one()
        q = select(Result).where(Result.run_id == run_id).order_by(Result.seq, Result.id)
        if not full:
            q = q.options(*WITHOUT_TRAFFIC)
        if limit is not None:
            q = q.limit(limit)
        results = await result_dicts(s, q, full=full) if limit != 0 else []
    return rd, results
