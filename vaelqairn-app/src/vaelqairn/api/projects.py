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

from vaelqairn import __version__, rescan
from vaelqairn.api.deps import (
    AppState,
    attachment,
    bad_request,
    get_or_404,
    load_run,
    not_found,
    project_out,
    refusals,
    safe_filename,
    state,
    zip_download,
)
from vaelqairn.db import rowcount
from vaelqairn.engine.assessment import start_assessment
from vaelqairn.engine.recording import delete_run_data
from vaelqairn.export.exporters import RunsArchive
from vaelqairn.export.report.content import MAX_RESULTS, SAMPLE_RESULTS, open_findings
from vaelqairn.export.report.html_report import render_html
from vaelqairn.export.report.loader import finding_images, load_report
from vaelqairn.export.report.markdown_report import render_markdown
from vaelqairn.export.sarif import MEDIA_TYPE as SARIF_TYPE
from vaelqairn.export.sarif import sarif_bytes
from vaelqairn.helper_models import HELPER
from vaelqairn.models import (
    ACTIVE_STATUSES,
    AUTOPILOT_ACTIVE,
    CHAT_MODULE,
    Attachment,
    AutopilotSession,
    Finding,
    KnowledgeEntry,
    Note,
    Project,
    ProjectRun,
    Run,
    Target,
)
from vaelqairn.project_scope import dedupe, move_run
from vaelqairn.schemas import (
    AssessmentIn,
    EngagementDetails,
    ProjectDeleted,
    ProjectFindingsIn,
    ProjectIn,
    ProjectOut,
    ProjectPatch,
    ProjectRunPatch,
    ProjectRunsIn,
    ProjectUsage,
)
from vaelqairn.scope import scope_of
from vaelqairn.serialize import project_dict, project_findings, project_memberships, project_stats
from vaelqairn.usage import project_usage, reprice
from vaelqairn.util import now_iso

router = APIRouter(prefix="/projects", tags=["projects"])
#: Project fields ``PATCH`` changes (and ``expected`` may guard), with their names in messages.
EDITABLE = {
    "name": "name",
    "description": "description",
    "tags": "tags",
    "target_ids": "targets",
    "engagement": "engagement details",
    "scope": "scope",
}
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
        helpers = select(Target.name).where(Target.id.in_(ids), Target.purpose == HELPER)
        if names := (await s.execute(helpers)).scalars().all():
            raise bad_request(f"A project lists targets, not helper models: {', '.join(names)}")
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
            scope=body.scope.model_dump(),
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


@router.post("/{project_id}/usage/reprice", response_model=ProjectUsage)
async def reprice_usage(project_id: str, st: AppState = Depends(state)) -> dict[str, Any]:
    """Price the project's finished runs at the targets' prices now (a mistyped price was kept with
    them). Returns the new usage; a second call changes nothing."""
    if not await reprice(st.db, project_id):
        raise not_found("Project not found")
    return await get_usage(project_id, st)


@router.patch("/{project_id}", response_model=ProjectOut)
async def patch_project(project_id: str, body: ProjectPatch, st: AppState = Depends(state)) -> ProjectOut:
    if body.name is not None and not body.name.strip():
        raise bad_request("The project name cannot be empty")
    async with st.db.write() as s:
        p = await get_or_404(s, Project, project_id, "Project")
        stored = {f: getattr(p, f) for f in EDITABLE}
        stored["engagement"] = EngagementDetails(**(p.engagement or {})).model_dump()
        stored["scope"] = scope_of(p.scope).model_dump()
        changed = [f for f, seen in (body.expected or {}).items() if f in EDITABLE and stored[f] != seen]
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
        if body.engagement is not None and "engagement" in updates:
            updates["engagement"] = body.engagement.model_dump(exclude_defaults=True)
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
        await get_or_404(s, Project, project_id, "Project")
        rows = (
            await s.execute(select(Run.id, Run.module, Run.status).where(Run.project_id == project_id))
        ).all()
    if any(status in ACTIVE_STATUSES or st.runs.is_active(rid) for rid, _, status in rows):
        raise HTTPException(status_code=409, detail="Stop the running runs first")
    if st.autopilot.busy(project_id):
        raise HTTPException(status_code=409, detail="Stop the Autopilot session first")
    for rid, module, _ in rows:
        if module == CHAT_MODULE:
            await st.chat.close(rid)
    async with st.db.write() as s:
        p = await get_or_404(s, Project, project_id, "Project")
        in_project = select(Run.id).where(Run.project_id == project_id)
        # A run launched meanwhile (after the check above) is queued in the database by now.
        if (await s.execute(in_project.where(Run.status.in_(ACTIVE_STATUSES)).limit(1))).first() is not None:
            raise HTTPException(status_code=409, detail="Stop the running runs first")
        # So is an Autopilot session; the deletion of its accounts is known in memory only.
        at_work = select(AutopilotSession.id).where(
            AutopilotSession.project_id == project_id, AutopilotSession.status.in_(AUTOPILOT_ACTIVE)
        )
        if st.autopilot.busy(project_id) or (await s.execute(at_work.limit(1))).first() is not None:
            raise HTTPException(status_code=409, detail="Stop the Autopilot session first")
        chats = (
            await s.execute(
                select(func.count())
                .select_from(Run)
                .where(Run.project_id == project_id, Run.module == CHAT_MODULE)
            )
        ).scalar_one()
        results = await delete_run_data(s, in_project)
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
    """Move runs into the project (with their findings, see ``move_run``; they go to the end of the
    report order). Runs already in the project are put back into its report."""
    async with st.db.write() as s:
        p = await get_or_404(s, Project, project_id, "Project")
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
    """Plan every module for every target first (nothing starts if one is invalid), create the runs in
    the project, then run them one after another (or all at once with ``sequential=false``)."""
    with refusals():
        await start_assessment(st.runs, project_id, body)
    return await project_out(st, project_id)


@router.put("/{project_id}/runs/order", response_model=ProjectOut)
async def reorder_runs(project_id: str, body: ProjectRunsIn, st: AppState = Depends(state)) -> ProjectOut:
    """Set the report order. Runs not listed keep their relative order after the listed ones."""
    async with st.db.write() as s:
        await get_or_404(s, Project, project_id, "Project")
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
    """Move findings to the project (a finding belongs to exactly one project). The run a finding was
    recorded for stays where it is, and moving that run later leaves the finding here (``move_run``)."""
    async with st.db.write() as s:
        p = await get_or_404(s, Project, project_id, "Project")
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


@router.get("/{project_id}/report")
async def report(
    project_id: str,
    fmt: Literal["html", "md", "zip", "sarif"] = Query("html", alias="format"),
    results: Literal["none", "sample", "all"] = "sample",
    download: bool = False,
    scope: Literal["full", "findings"] = "full",
    st: AppState = Depends(state),
) -> Response:
    """One report for the whole project (``scope=findings``: without each run's own section): the notes
    marked for the report, the runs that are in the report (in report order) and the project's findings.
    ``zip`` bundles the HTML and Markdown reports, every note (``notes.json``), the confirmed knowledge
    (``knowledge.json``) and every reported run's full data (results as CSV/JSONL/Parquet, summary tables,
    manifest)."""
    project = await project_out(st, project_id)
    if fmt == "sarif":  # the findings only, without evidence; ``results`` and ``scope`` don't apply
        async with st.db.session() as s:
            found = await project_findings(s, project_id)
        headers = attachment(f"{safe_filename(project.name)}.sarif")
        return Response(sarif_bytes(found), media_type=SARIF_TYPE, headers=headers)
    # Reports show a capped number of results per run (the ZIP's data/ folder loads each in full below).
    findings_only = scope == "findings"
    limit = 0 if findings_only else {"none": 0, "sample": SAMPLE_RESULTS, "all": MAX_RESULTS}[results]
    with refusals():
        data = await load_report(st.db, project, results_per_run=limit, findings_only=findings_only)
    base = f"{safe_filename(project.name)}_report"

    # Rendering a large report is CPU-bound: a worker thread keeps live run events flowing meanwhile.
    async def html_report() -> str:
        images = await finding_images(st.db, open_findings(data.findings))
        return await asyncio.to_thread(
            lambda: render_html(data.project, data.runs, results_mode=results, files=images, **data.extras)
        )

    def md_report(*, bundled: bool = False) -> Awaitable[str]:
        return asyncio.to_thread(
            lambda: render_markdown(
                data.project, data.runs, results_mode=results, bundled=bundled, **data.extras
            )
        )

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
    html_text, md_text = await html_report(), await md_report(bundled=True)
    project_json = {
        "vaelqairn_project": 1,
        "app_version": __version__,
        "exported_at": now_iso(),
        **data.project,
        "applications": data.applications,
        "runs": [
            {"run_id": rd["id"], "name": rd["name"], "notes": rd.get("notes") or ""} for rd, _ in data.runs
        ],
    }

    async def build(zf: zipfile.ZipFile) -> None:
        zf.writestr("report.html", html_text)
        zf.writestr("report.md", md_text)
        zf.writestr("findings.json", json.dumps(data.findings, ensure_ascii=False, indent=2, default=str))
        sums = []
        for a in (a for f in data.findings for a in f["attachments"]):  # one file in memory at a time
            async with st.db.session() as s:
                content = await s.scalar(select(Attachment.data).where(Attachment.id == a["id"]))
            if content is not None:
                await asyncio.to_thread(zf.writestr, a["path"], content)  # up to 10 MB to compress
                sums.append(f"{a['sha256']}  {a['path']}\n")
        if sums:
            zf.writestr("attachments/SHA256SUMS.txt", "".join(sums))
        zf.writestr("notes.json", json.dumps(data.notes, ensure_ascii=False, indent=2, default=str))
        zf.writestr("knowledge.json", json.dumps(data.knowledge, ensure_ascii=False, indent=2, default=str))
        zf.writestr("project.json", json.dumps(project_json, ensure_ascii=False, indent=2, default=str))
        archive = RunsArchive(zf, root="data/")
        for rd, _ in data.runs:  # every result, one run in memory at a time
            full = await load_run(st, rd["id"])
            await asyncio.to_thread(archive.add, *full)
        await asyncio.to_thread(archive.finish)

    return await zip_download(build, f"{safe_filename(project.name)}.zip")
