"""Security findings: create (manually or from a module's suggestion), triage, list."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn.api.deps import AppState, bad_request, not_found, state
from vaelqairn.export.report.provenance import add_provenance
from vaelqairn.models import Finding, Result, Run
from vaelqairn.project_scope import ProjectNotFoundError, resolve_project
from vaelqairn.schemas import EvidenceIn, FindingIn, FindingOut, FindingPatch
from vaelqairn.security.atlas import ATLAS_VERSION, atlas_for, unknown_ids
from vaelqairn.security.owasp import OWASP_LLM_2025
from vaelqairn.serialize import by_severity, evidence_keys, finding_dict, project_findings, result_evidence
from vaelqairn.util import now_iso

router = APIRouter(prefix="/findings", tags=["findings"])


def _surface_name(run: Run | None) -> str | None:
    """The label of the run's surface when it is not the target's primary (copied into the finding)."""
    surface = (run.target_snapshot or {}).get("surface") if run else None
    if not isinstance(surface, dict) or surface.get("primary"):
        return None
    return str(surface.get("label") or surface.get("name") or "") or None


def _check_category(category: str | None) -> None:
    if category and category not in OWASP_LLM_2025:
        raise bad_request(f"Unknown category '{category}'; use one of {', '.join(OWASP_LLM_2025)} or none")


def _clean_atlas(ids: list[str] | None) -> list[str] | None:
    """Deduplicated, known ATLAS technique ids (``None`` passes through: "use the default")."""
    if ids is None:
        return None
    ids = list(dict.fromkeys(i.strip() for i in ids if i and i.strip()))
    if bad := unknown_ids(ids):
        raise bad_request(f"Unknown ATLAS technique(s): {', '.join(bad)} (catalogue {ATLAS_VERSION})")
    return ids


async def _check_project_evidence(s: AsyncSession, rows: Iterable[Result], project_id: str | None) -> None:
    """A finding without a run takes evidence only from runs of its own project: a report would
    otherwise quote another project's traffic."""
    run_ids = {r.run_id for r in rows}
    if not run_ids:
        return
    projects = set((await s.execute(select(Run.project_id).where(Run.id.in_(run_ids)))).scalars())
    if projects - {project_id}:
        raise bad_request("Evidence must come from runs of the finding's project")


@router.get("", response_model=list[FindingOut])
async def list_findings(
    run_id: str | None = None,
    project_id: str | None = None,
    severity: str | None = None,
    status: str | None = None,
    category: str | None = None,
    st: AppState = Depends(state),
) -> list[dict[str, Any]]:
    async with st.db.session() as s:
        if project_id:
            out = await project_findings(s, project_id)
            if run_id:
                out = [f for f in out if f["run_id"] == run_id]
        else:
            q = select(Finding, Run.name).outerjoin(Run, Run.id == Finding.run_id)
            if run_id:
                q = q.where(Finding.run_id == run_id)
            out = by_severity([finding_dict(f, name) for f, name in (await s.execute(q)).all()])
    if severity:
        out = [f for f in out if f["severity"] in severity.split(",")]
    if status:
        out = [f for f in out if f["status"] in status.split(",")]
    if category:
        out = [f for f in out if (f["category"] or "") in category.split(",")]
    return out


@router.post("", response_model=FindingOut)
async def create_finding(body: FindingIn, st: AppState = Depends(state)) -> dict[str, Any]:
    _check_category(body.category)
    atlas = _clean_atlas(body.atlas)
    if not body.title.strip():
        raise bad_request("The title cannot be empty")
    async with st.db.write() as s:
        run = await s.get(Run, body.run_id) if body.run_id else None
        if body.run_id and run is None:
            raise bad_request("Run not found")
        evidence = []
        rows: list[Result] = []
        if body.result_ids:
            rows = list(
                (
                    await s.execute(select(Result).where(Result.id.in_(body.result_ids)).order_by(Result.seq))
                ).scalars()
            )
            unknown = sorted(set(body.result_ids) - {r.id for r in rows})
            if unknown:
                raise bad_request(f"Unknown result id(s): {', '.join(map(str, unknown))}")
            if body.run_id and any(r.run_id != body.run_id for r in rows):
                raise bad_request("Evidence must come from the finding's run")
            evidence = [result_evidence(r) for r in rows]
        # The run's project, else the one named, else General.
        try:
            project = await resolve_project(s, run.project_id if run and run.project_id else body.project_id)
        except ProjectNotFoundError as e:
            raise bad_request(str(e)) from e
        if run is None:
            await _check_project_evidence(s, rows, project.id)
        if run is not None and body.source != "manual":
            dup = (
                await s.execute(
                    select(Finding.id).where(Finding.run_id == run.id, Finding.source == body.source)
                )
            ).first()
            if dup:
                raise bad_request("This suggestion was already added as a finding")
        if body.source.startswith("canary:"):  # one finding per planted canary and project
            dup = (
                await s.execute(
                    select(Finding.id).where(Finding.project_id == project.id, Finding.source == body.source)
                )
            ).first()
            if dup:
                raise bad_request(
                    "This planted canary already has a finding in the project; add evidence to it"
                )
        f = Finding(
            project_id=project.id,
            title=body.title.strip(),
            severity=body.severity,
            category=body.category or None,
            status=body.status,
            description=body.description,
            recommendation=body.recommendation,
            run_id=run.id if run else None,
            target_name=(run.target_snapshot or {}).get("name") if run else None,
            surface_name=_surface_name(run),
            module=run.module if run else None,
            atlas=atlas if atlas is not None else atlas_for(run.module if run else None, body.category),
            evidence=evidence,
            source=body.source,
        )
        s.add(f)
        await s.flush()
        return finding_dict(f, run.name if run else None)


@router.get("/{finding_id}", response_model=FindingOut)
async def get_finding(finding_id: str, st: AppState = Depends(state)) -> dict[str, Any]:
    async with st.db.session() as s:
        f = await s.get(Finding, finding_id)
        if f is None:
            raise not_found("Finding not found")
        run = await s.get(Run, f.run_id) if f.run_id else None
    return finding_dict(f, run.name if run else None)


@router.get("/{finding_id}/provenance")
async def get_provenance(finding_id: str, st: AppState = Depends(state)) -> dict[str, Any]:
    """How the finding was found: method, detection, run context, the evidence conversations and how
    to reproduce it (the report's How It Was Found section, as data)."""
    async with st.db.session() as s:
        f = await s.get(Finding, finding_id)
        if f is None:
            raise not_found("Finding not found")
        run = await s.get(Run, f.run_id) if f.run_id else None
        item = finding_dict(f, run.name if run else None)
        await add_provenance(s, [item])
    return item["provenance"]


@router.patch("/{finding_id}", response_model=FindingOut)
async def patch_finding(finding_id: str, body: FindingPatch, st: AppState = Depends(state)) -> dict[str, Any]:
    _check_category(body.category)
    async with st.db.write() as s:
        f = await s.get(Finding, finding_id)
        if f is None:
            raise not_found("Finding not found")
        for field, value in body.model_dump(exclude_unset=True).items():
            if field == "category":
                f.category = value or None
            elif field == "atlas":
                f.atlas = _clean_atlas(value or [])
            elif field == "title" and value is not None:
                if not value.strip():
                    raise bad_request("The title cannot be empty")
                f.title = value.strip()
            elif value is not None:
                setattr(f, field, value)
        f.updated_at = now_iso()
        run = await s.get(Run, f.run_id) if f.run_id else None
        return finding_dict(f, run.name if run else None)


@router.post("/{finding_id}/evidence", response_model=FindingOut)
async def add_evidence(finding_id: str, body: EvidenceIn, st: AppState = Depends(state)) -> dict[str, Any]:
    """Add results as evidence to an existing finding (they are copied, like at creation)."""
    async with st.db.write() as s:
        f = await s.get(Finding, finding_id)
        if f is None:
            raise not_found("Finding not found")
        rows = (
            (await s.execute(select(Result).where(Result.id.in_(body.result_ids)).order_by(Result.seq)))
            .scalars()
            .all()
        )
        unknown = sorted(set(body.result_ids) - {r.id for r in rows})
        if unknown:
            raise bad_request(f"Unknown result id(s): {', '.join(map(str, unknown))}")
        if f.run_id and any(r.run_id != f.run_id for r in rows):
            raise bad_request("Evidence must come from the finding's run")
        if not f.run_id:
            await _check_project_evidence(s, rows, f.project_id)
        have = evidence_keys(f.evidence)
        new = [result_evidence(r) for r in rows if (r.run_id, r.id) not in have]
        f.evidence = [*(f.evidence or []), *new]
        f.updated_at = now_iso()
        run = await s.get(Run, f.run_id) if f.run_id else None
        return finding_dict(f, run.name if run else None)


@router.delete("/{finding_id}/evidence/{result_id}", response_model=FindingOut)
async def remove_evidence(
    finding_id: str, result_id: int, run_id: str | None = None, st: AppState = Depends(state)
) -> dict[str, Any]:
    """Remove a result from the evidence. ``run_id`` names its run: a finding can hold two results with
    one id (the ids of a deleted run's results are handed out again); without it both are removed."""
    async with st.db.write() as s:
        f = await s.get(Finding, finding_id)
        if f is None:
            raise not_found("Finding not found")
        f.evidence = [
            e
            for e in f.evidence or []
            if e.get("result_id") != result_id or (run_id is not None and e.get("run_id") != run_id)
        ]
        f.updated_at = now_iso()
        run = await s.get(Run, f.run_id) if f.run_id else None
        return finding_dict(f, run.name if run else None)


@router.delete("/{finding_id}")
async def delete_finding(finding_id: str, st: AppState = Depends(state)) -> dict[str, bool]:
    async with st.db.write() as s:
        f = await s.get(Finding, finding_id)
        if f is None:
            raise not_found("Finding not found")
        await s.delete(f)
    return {"ok": True}


@router.get("/-/sources", include_in_schema=False)
async def sources(run_id: str = Query(...), st: AppState = Depends(state)) -> list[str]:
    """Suggestion keys already turned into findings for a run (the UI disables those buttons).
    A planted canary has one finding per project, so its key counts as added once the project has it."""
    async with st.db.session() as s:
        out = set((await s.execute(select(Finding.source).where(Finding.run_id == run_id))).scalars())
        run = await s.get(Run, run_id)
        if run is not None and run.project_id:
            out |= set(
                (
                    await s.execute(
                        select(Finding.source).where(
                            Finding.project_id == run.project_id, Finding.source.like("canary:%")
                        )
                    )
                ).scalars()
            )
        return sorted(out)
