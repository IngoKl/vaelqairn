"""Projects: the workspace every run, chat session and finding belongs to, reported and exported
together. Targets and prompt sets are a shared library a project refers to (``target_ids``)."""

from __future__ import annotations

import asyncio
import json
import zipfile
from collections.abc import Awaitable
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import Response
from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn import __version__, canaries, registry, rescan
from vaelqairn.api.deps import (
    AppState,
    attachment,
    bad_request,
    load_run,
    not_found,
    project_or_404,
    project_out,
    safe_filename,
    state,
    zip_download,
)
from vaelqairn.db import rowcount
from vaelqairn.engine.launch import LaunchError, add_run, plan_run
from vaelqairn.export.exporters import RunsArchive
from vaelqairn.export.report import MAX_RESULTS, SAMPLE_RESULTS, owasp_coverage, render_html, render_markdown
from vaelqairn.export.report.provenance import add_provenance, describe_sources
from vaelqairn.jsonschema import form_schema
from vaelqairn.knowledge import entry_dict, project_entries
from vaelqairn.models import (
    BeaconAgent,
    BeaconHit,
    BeaconMcpServer,
    BeaconPage,
    BeaconToken,
    Finding,
    KnowledgeEntry,
    Note,
    Project,
    ProjectRun,
    Result,
    Run,
    Target,
)
from vaelqairn.modules.tool_enumeration import add_drift_to_report
from vaelqairn.notes import project_notes
from vaelqairn.project_scope import ACTIVE, CHAT_MODULE, dedupe, general_project, move_run
from vaelqairn.schemas import (
    AssessmentIn,
    ProjectDeleted,
    ProjectFindingsIn,
    ProjectIn,
    ProjectOut,
    ProjectPatch,
    ProjectRunPatch,
    ProjectRunsIn,
    ProjectUsage,
    RunCreate,
)
from vaelqairn.serialize import project_dict, project_findings, project_memberships, project_stats
from vaelqairn.usage import project_usage
from vaelqairn.util import now_iso

router = APIRouter(prefix="/projects", tags=["projects"])
#: Project fields ``PATCH`` changes (and ``expected`` may guard), with their names in messages.
EDITABLE = {"name": "name", "description": "description", "tags": "tags", "target_ids": "targets"}
REPORT_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; "
    "frame-ancestors 'self'"
)


async def _check_targets(s: AsyncSession, target_ids: list[str]) -> list[str]:
    """Library targets, de-duplicated in order; 400 for ids that don't exist."""
    ids = dedupe(target_ids)
    if ids:
        found = set((await s.execute(select(Target.id).where(Target.id.in_(ids)))).scalars())
        if missing := [t for t in ids if t not in found]:
            raise bad_request(f"Unknown target(s): {', '.join(missing)}")
    return ids


@router.get("", response_model=list[ProjectOut])
async def list_projects(
    run_id: str | None = Query(None, description="Only the project this run belongs to"),
    st: AppState = Depends(state),
) -> list[ProjectOut]:
    async with st.db.session() as s:
        stats = await project_stats(s)
        q = select(Project).order_by(Project.updated_at.desc())
        if run_id:
            q = q.where(Project.id.in_(select(Run.project_id).where(Run.id == run_id)))
        projects = (await s.execute(q)).scalars().all()
    return [ProjectOut.model_validate(project_dict(p, stats.get(p.id))) for p in projects]


@router.post("", response_model=ProjectOut)
async def create_project(body: ProjectIn, st: AppState = Depends(state)) -> ProjectOut:
    if not body.name.strip():
        raise bad_request("The project name cannot be empty")
    async with st.db.write() as s:
        p = Project(
            name=body.name.strip(),
            description=body.description,
            tags=body.tags,
            target_ids=await _check_targets(s, body.target_ids),
        )
        s.add(p)
        await s.flush()
        pid = p.id
    return await project_out(st, pid)


@router.get("/{project_id}", response_model=ProjectOut)
async def get_project(project_id: str, st: AppState = Depends(state)) -> ProjectOut:
    return await project_out(st, project_id)


@router.get("/{project_id}/usage", response_model=ProjectUsage)
async def get_usage(project_id: str, st: AppState = Depends(state)) -> dict[str, Any]:
    """Requests and tokens the project spent, per target (see ``vaelqairn.usage``)."""
    out = await project_usage(st.db, project_id)
    if out is None:
        raise not_found("Project not found")
    return out


@router.patch("/{project_id}", response_model=ProjectOut)
async def patch_project(project_id: str, body: ProjectPatch, st: AppState = Depends(state)) -> ProjectOut:
    if body.name is not None and not body.name.strip():
        raise bad_request("The project name cannot be empty")
    async with st.db.write() as s:
        p = await project_or_404(s, project_id)
        changed = [f for f, seen in (body.expected or {}).items() if f in EDITABLE and getattr(p, f) != seen]
        if changed:
            raise HTTPException(
                409,
                f"The project's {', '.join(EDITABLE[f] for f in changed)} changed elsewhere "
                "(another tab, or a run that added its target) after you loaded it. Reload, then try again.",
            )
        updates = {
            k: v
            for k, v in body.model_dump(exclude_unset=True, exclude={"expected"}).items()
            if v is not None
        }
        if "name" in updates:
            updates["name"] = updates["name"].strip()
        if "target_ids" in updates:
            updates["target_ids"] = await _check_targets(s, updates["target_ids"])
        for field, value in updates.items():
            setattr(p, field, value)
    return await project_out(st, project_id)


@router.delete("/{project_id}", response_model=ProjectDeleted)
async def delete_project(project_id: str, st: AppState = Depends(state)) -> ProjectDeleted:
    """Delete the project and everything in it: runs with their results, chat sessions, findings, notes
    and report memberships. Refused (409) while one of its runs is running or queued."""
    async with st.db.session() as s:
        await project_or_404(s, project_id)
        rows = (
            await s.execute(select(Run.id, Run.module, Run.status).where(Run.project_id == project_id))
        ).all()
    if any(status in ACTIVE or st.runs.is_active(rid) for rid, _, status in rows):
        raise HTTPException(status_code=409, detail="Stop the running runs first")
    for rid, module, _ in rows:
        if module == CHAT_MODULE:
            await st.chat.close(rid)
    async with st.db.write() as s:
        p = await project_or_404(s, project_id)
        in_project = select(Run.id).where(Run.project_id == project_id)
        # A run launched meanwhile (after the check above) is queued in the database by now.
        if (await s.execute(in_project.where(Run.status.in_(ACTIVE)).limit(1))).first() is not None:
            raise HTTPException(status_code=409, detail="Stop the running runs first")
        chats = (
            await s.execute(
                select(func.count())
                .select_from(Run)
                .where(Run.project_id == project_id, Run.module == CHAT_MODULE)
            )
        ).scalar_one()
        results = rowcount(await s.execute(delete(Result).where(Result.run_id.in_(in_project))))
        await s.execute(delete(BeaconHit).where(BeaconHit.run_id.in_(in_project)))
        await s.execute(delete(BeaconToken).where(BeaconToken.run_id.in_(in_project)))
        await s.execute(delete(BeaconPage).where(BeaconPage.run_id.in_(in_project)))
        await s.execute(delete(BeaconMcpServer).where(BeaconMcpServer.run_id.in_(in_project)))
        await s.execute(delete(BeaconAgent).where(BeaconAgent.run_id.in_(in_project)))
        findings = rowcount(await s.execute(delete(Finding).where(Finding.project_id == project_id)))
        notes = rowcount(await s.execute(delete(Note).where(Note.project_id == project_id)))
        knowledge = rowcount(
            await s.execute(delete(KnowledgeEntry).where(KnowledgeEntry.project_id == project_id))
        )
        await s.execute(delete(ProjectRun).where(ProjectRun.project_id == project_id))
        runs = rowcount(await s.execute(delete(Run).where(Run.project_id == project_id)))
        await s.delete(p)
    deleted = {
        "runs": runs - chats,
        "chats": chats,
        "findings": findings,
        "notes": notes,
        "knowledge": knowledge,
        "results": results,
    }
    return ProjectDeleted(deleted=deleted)


@router.post("/{project_id}/runs", response_model=ProjectOut)
async def add_runs(project_id: str, body: ProjectRunsIn, st: AppState = Depends(state)) -> ProjectOut:
    """Move runs into the project (with their findings; they go to the end of the report order).
    Runs already in the project are put back into its report."""
    async with st.db.write() as s:
        p = await project_or_404(s, project_id)
        runs = {r.id: r for r in (await s.execute(select(Run).where(Run.id.in_(body.run_ids)))).scalars()}
        if missing := [r for r in body.run_ids if r not in runs]:
            raise bad_request(f"Unknown run(s): {', '.join(missing)}")
        moved: list[str] = []
        for rid in dict.fromkeys(body.run_ids):
            if await move_run(s, runs[rid], p):
                moved.append(rid)
            else:
                pr = await s.get(ProjectRun, (project_id, rid))
                if pr is not None:
                    pr.in_report = True
        p.updated_at = now_iso()
    if moved:  # their responses are checked against this project's planted canaries
        await rescan.rescan_canaries(st.db, st.runs, project_id, moved)
    return await project_out(st, project_id)


@router.post("/{project_id}/assessment", response_model=ProjectOut)
async def run_assessment(project_id: str, body: AssessmentIn, st: AppState = Depends(state)) -> ProjectOut:
    """Plan every module first (nothing starts if one is invalid), create the runs in the project,
    then run them one after another (or all at once with ``sequential=false``)."""
    async with st.db.write() as s:
        p = await project_or_404(s, project_id)
        planned = []
        planted = canaries.active(p.canaries, body.target_id)
        for module_id in dict.fromkeys(body.modules):
            # Fields that take planted canaries start with the project's (explicit params win).
            module_cls = registry.MODULES.get(module_id)
            filled = canaries.prefill(form_schema(module_cls.Params), planted) if module_cls else {}
            create = RunCreate(
                module=module_id,
                target_id=body.target_id,
                surface_id=body.surfaces.get(module_id),
                prompt_set_id=body.prompt_sets.get(module_id),
                params={**filled, **body.params.get(module_id, {})},
                options=body.options,
                tags=body.tags,
                project_id=project_id,
            )
            try:
                planned.append((await plan_run(s, create), create))
            except LaunchError as e:
                raise bad_request(f"{module_id}: {e}") from e
        runs = [await add_run(s, plan, create, p) for plan, create in planned]
    prev: str | None = None
    for run in runs:
        st.runs.launch(run.id, after=prev if body.sequential else None)
        prev = run.id
    return await project_out(st, project_id)


@router.delete("/{project_id}/runs/{run_id}", response_model=ProjectOut)
async def remove_run(project_id: str, run_id: str, st: AppState = Depends(state)) -> ProjectOut:
    """Leave the run out of the project's report (the run stays in the project)."""
    async with st.db.write() as s:
        p = await project_or_404(s, project_id)
        pr = await s.get(ProjectRun, (project_id, run_id))
        if pr is not None and pr.in_report:
            pr.in_report = False
            p.updated_at = now_iso()
    return await project_out(st, project_id)


@router.put("/{project_id}/runs/order", response_model=ProjectOut)
async def reorder_runs(project_id: str, body: ProjectRunsIn, st: AppState = Depends(state)) -> ProjectOut:
    """Set the report order. Runs not listed keep their relative order after the listed ones."""
    async with st.db.write() as s:
        await project_or_404(s, project_id)
        members = [pr for pr, _ in await project_memberships(s, project_id)]
        rank = {rid: i for i, rid in enumerate(body.run_ids)}
        members.sort(key=lambda pr: (rank.get(pr.run_id, len(rank)), pr.position))
        for i, pr in enumerate(members, start=1):
            pr.position = i
    return await project_out(st, project_id)


@router.patch("/{project_id}/runs/{run_id}", response_model=ProjectOut)
async def patch_membership(
    project_id: str, run_id: str, body: ProjectRunPatch, st: AppState = Depends(state)
) -> ProjectOut:
    """Whether the run is in the report at all. (Its note is the run's own notes.)"""
    async with st.db.write() as s:
        pr = await s.get(ProjectRun, (project_id, run_id))
        if pr is None:
            raise not_found("Run is not in this project")
        if body.in_report is not None:
            pr.in_report = body.in_report
    return await project_out(st, project_id)


@router.post("/{project_id}/findings")
async def add_findings(
    project_id: str, body: ProjectFindingsIn, st: AppState = Depends(state)
) -> list[dict[str, Any]]:
    """Move findings to the project (a finding belongs to exactly one project)."""
    async with st.db.write() as s:
        p = await project_or_404(s, project_id)
        found = {
            f.id: f
            for f in (await s.execute(select(Finding).where(Finding.id.in_(body.finding_ids)))).scalars()
        }
        if missing := [f for f in body.finding_ids if f not in found]:
            raise bad_request(f"Unknown finding(s): {', '.join(missing)}")
        for f in found.values():
            f.project_id = project_id
        # Notes about the findings go with them.
        await s.execute(update(Note).where(Note.finding_id.in_(list(found))).values(project_id=project_id))
        p.updated_at = now_iso()
    async with st.db.session() as s:
        return await project_findings(s, project_id)


@router.delete("/{project_id}/findings/{finding_id}")
async def remove_finding(
    project_id: str, finding_id: str, st: AppState = Depends(state)
) -> list[dict[str, Any]]:
    """Take a finding out of the project: it moves to its run's project if that is another one,
    else to "General" (a finding always belongs to a project; delete it to get rid of it)."""
    async with st.db.write() as s:
        await project_or_404(s, project_id)
        f = await s.get(Finding, finding_id)
        if f is not None and f.project_id == project_id:
            run = await s.get(Run, f.run_id) if f.run_id else None
            if run is not None and run.project_id and run.project_id != project_id:
                f.project_id = run.project_id
            else:
                general = await general_project(s)
                if general.id == project_id:
                    raise bad_request("Move the finding to another project, or delete it")
                f.project_id = general.id
            await s.execute(update(Note).where(Note.finding_id == f.id).values(project_id=f.project_id))
    async with st.db.session() as s:
        return await project_findings(s, project_id)


@router.get("/{project_id}/report")
async def report(
    project_id: str,
    fmt: Literal["html", "md", "zip"] = Query("html", alias="format"),
    results: Literal["none", "sample", "all"] = "sample",
    download: bool = False,
    st: AppState = Depends(state),
) -> Response:
    """One report for the whole project: the notes marked for the report, the runs that are in the
    report (in report order) and the project's findings. ``zip`` bundles the HTML and Markdown reports,
    every note (``notes.json``), the confirmed knowledge (``knowledge.json``) and every reported run's full data (results as CSV/JSONL/Parquet,
    summary tables, manifest)."""
    project = await project_out(st, project_id)
    pdict = project.model_dump(exclude={"runs"})
    # Reports show a capped number of results per run (the ZIP's data/ folder loads each in full below).
    limit = {"none": 0, "sample": SAMPLE_RESULTS, "all": MAX_RESULTS}[results]
    loaded: list[tuple[dict[str, Any], list[dict[str, Any]]]] = []
    for member in project.runs or []:
        if not member.in_report:
            continue
        rd, res = await load_run(st, member.run.id, limit=limit, full=False)
        loaded.append((rd, res))
    run_dicts = [rd for rd, _ in loaded]
    async with st.db.session() as s:
        await add_drift_to_report(s, run_dicts)
        found = await project_findings(s, project_id)
        # How each finding was found (method, detection, run context, transcripts, reproduction).
        await add_provenance(s, found)
    module_owasp = {m.id: list(m.owasp) for m in registry.MODULES.values()}
    security = bool(found) or any(module_owasp.get(rd["module"]) for rd in run_dicts)
    extras: dict[str, Any] = (
        {"findings": found, "coverage": owasp_coverage(run_dicts, found, module_owasp)} if security else {}
    )
    if project.canaries and (planted := await canaries.project_report(st.db, project_id)):
        async with st.db.session() as s:
            names = dict((await s.execute(select(Target.id, Target.name))).all())
        titles = {f["id"]: f["title"] for f in found}
        extras["canaries"] = canaries.report_rows(planted, names, titles)
    extras["usage"] = await project_usage(st.db, project_id)
    async with st.db.session() as s:
        notes = await project_notes(s, project_id)
    extras["notes"] = [n for n in notes if n["in_report"]]
    async with st.db.session() as s:
        rows = await project_entries(s, project_id, statuses=("confirmed",))
        texts = await describe_sources(s, [dict(e.source or {}) for e in rows])
        knowledge = [{**entry_dict(e), "source_text": t} for e, t in zip(rows, texts, strict=True)]
    extras["knowledge"] = [e for e in knowledge if e["in_report"]]
    base = f"{safe_filename(project.name)}_report"

    # Rendering a large report is CPU-bound: a worker thread keeps live run events flowing meanwhile.
    def html_report() -> Awaitable[str]:
        return asyncio.to_thread(lambda: render_html(pdict, loaded, results_mode=results, **extras))

    def md_report() -> Awaitable[str]:
        return asyncio.to_thread(lambda: render_markdown(pdict, loaded, results_mode=results, **extras))

    if fmt == "html":
        body = await html_report()
        headers = attachment(f"{base}.html") if download else {}
        # The report quotes attacker-controlled model output and is opened on the app's own origin:
        # everything is escaped, and this policy forbids scripts and remote loads as a second line.
        headers |= {"Content-Security-Policy": REPORT_CSP, "X-Content-Type-Options": "nosniff"}
        return Response(body, media_type="text/html; charset=utf-8", headers=headers)
    if fmt == "md":
        body = await md_report()
        return Response(body, media_type="text/markdown; charset=utf-8", headers=attachment(f"{base}.md"))
    html_text, md_text = await html_report(), await md_report()
    project_json = {
        "vaelqairn_project": 1,
        "app_version": __version__,
        "exported_at": now_iso(),
        **pdict,
        "runs": [
            {"run_id": rd["id"], "name": rd["name"], "notes": rd.get("notes") or ""} for rd, _ in loaded
        ],
    }

    async def build(zf: zipfile.ZipFile) -> None:
        zf.writestr("report.html", html_text)
        zf.writestr("report.md", md_text)
        zf.writestr("findings.json", json.dumps(found, ensure_ascii=False, indent=2, default=str))
        zf.writestr("notes.json", json.dumps(notes, ensure_ascii=False, indent=2, default=str))
        zf.writestr("knowledge.json", json.dumps(knowledge, ensure_ascii=False, indent=2, default=str))
        zf.writestr("project.json", json.dumps(project_json, ensure_ascii=False, indent=2, default=str))
        archive = RunsArchive(zf, root="data/")
        for rd, _ in loaded:  # every result, one run in memory at a time
            data = await load_run(st, rd["id"])
            await asyncio.to_thread(archive.add, *data)
        await asyncio.to_thread(archive.finish)

    return await zip_download(build, f"{safe_filename(project.name)}.zip")
