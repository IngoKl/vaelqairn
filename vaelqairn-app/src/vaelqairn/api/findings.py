"""Security findings: create (manually or from a module's suggestion), triage, list."""

from __future__ import annotations

import asyncio
from collections.abc import Iterable
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn import suggestions
from vaelqairn.api.deps import AppState, bad_request, not_found, state
from vaelqairn.api.runs import launch_in_order, plan_repeat
from vaelqairn.engine.launch import add_run
from vaelqairn.export.report.provenance import add_provenance, suggestion_provenance
from vaelqairn.models import Finding, Result, Run
from vaelqairn.project_scope import ProjectNotFoundError, resolve_project
from vaelqairn.registry import module_label
from vaelqairn.schemas import EvidenceIn, FindingIn, FindingOut, FindingPatch, Strict
from vaelqairn.security import cvss
from vaelqairn.security.atlas import ATLAS_VERSION, atlas_for, unknown_ids
from vaelqairn.security.owasp import MODULE_ASI, OWASP_ASI_2026, OWASP_LLM_2025, asi_for
from vaelqairn.serialize import (
    by_severity,
    evidence_keys,
    finding_dict,
    project_findings,
    result_evidence,
)
from vaelqairn.util import name_list, now_iso

router = APIRouter(prefix="/findings", tags=["findings"])


class SuggestionRef(Strict):
    """A suggestion group (``GET /findings/-/suggestions``)."""

    id: str


class DismissSuggestion(SuggestionRef):
    project_id: str
    dismissed: bool = True
    #: Only these suggestion keys of the group (default: all of them).
    keys: list[str] | None = None


class RetestRequest(Strict):
    project_id: str
    finding_ids: list[str]


class RetestRunPlan(BaseModel):
    """One run a retest starts, shared by every finding that came from the run it repeats."""

    of_run_id: str
    name: str
    module: str
    target_name: str
    requests: int
    findings: int
    warnings: list[str]


class RetestSkipped(BaseModel):
    finding_id: str
    title: str
    reason: str


class RetestPlan(BaseModel):
    runs: list[RetestRunPlan]
    requests: int
    #: Findings the runs retest.
    findings: int
    #: Findings that cannot be retested, or only in part (then they are also counted above).
    skipped: list[RetestSkipped]


#: Two retests started at once would each find none running and send everything twice.
_STARTING = asyncio.Lock()


async def _groups(s: AsyncSession, project_id: str) -> list[dict[str, Any]]:
    runs = await suggestions.project_runs(s, project_id)
    return suggestions.build_groups(list(runs.values()), await project_findings(s, project_id))


async def _check_not_recorded(s: AsyncSession, project_id: str, source: str, run_ids: set[str]) -> None:
    """One finding per problem: refuse a suggestion that a finding of the project already records."""
    runs = await suggestions.project_runs(s, project_id)
    found = await project_findings(s, project_id)
    for key in suggestions.source_keys(source):
        for run_id in run_ids & runs.keys():
            if f := suggestions.covering(runs[run_id], key, found, runs):
                if key.startswith("canary:"):
                    raise bad_request(
                        "This planted canary already has a finding in the project; add evidence to it"
                    )
                raise bad_request(
                    f"This suggestion was already added as a finding (“{f['title']}”); add evidence to it"
                )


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


def _clean_agentic(ids: list[str]) -> list[str]:
    ids = sorted({i.strip().upper() for i in ids if i.strip()})
    if bad := [i for i in ids if i not in OWASP_ASI_2026]:
        raise bad_request(f"Unknown OWASP Agentic id(s): {', '.join(bad)}; use ASI01 to ASI10")
    return ids


def _rate(vector: str, score: float | None) -> tuple[str, float | None]:
    try:
        return cvss.rate(vector, score)
    except ValueError as e:
        raise bad_request(str(e)) from e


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
    agentic: str | None = None,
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
    if agentic:
        out = [f for f in out if set(f["agentic"]) & set(agentic.split(","))]
    return out


@router.get("/-/classification")
async def classification() -> dict[str, Any]:
    """The choices a finding's classification offers."""
    return {"agentic": OWASP_ASI_2026, "modules": MODULE_ASI, "calculators": cvss.CALCULATORS}


@router.get("/-/cvss")
async def rate_vector(vector: str = Query(..., max_length=300)) -> dict[str, Any]:
    """Check a vector; the score (3.1 only) and its rating."""
    _, score = _rate(vector, None)
    return {"score": score, "rating": None if score is None else cvss.rating(score)}


@router.get("/-/suggestions")
async def list_suggestions(project_id: str, st: AppState = Depends(state)) -> list[dict[str, Any]]:
    """The project's suggested findings grouped to one per problem (``vaelqairn.suggestions``)."""
    async with st.db.session() as s:
        return await _groups(s, project_id)


@router.get("/-/suggestions/evidence")
async def suggestion_evidence(
    project_id: str,
    suggestion: str = Query(..., max_length=500, description="The group's id"),
    st: AppState = Depends(state),
) -> dict[str, Any]:
    """What a suggestion rests on, to review it before it becomes a finding: how it was found, and every
    exchange with the reason it counts (the shape of a finding's provenance)."""
    async with st.db.session() as s:
        groups = [g for g in await _groups(s, project_id) if g["id"] == suggestion]
        # A dismissed part of the same problem has the same id.
        group = min(groups, key=lambda g: g["state"] != "pending", default=None)
        if group is None:
            raise not_found("This suggestion is gone: it became a finding, or its results no longer count")
        return await suggestion_provenance(s, group)


@router.post("/-/suggestions/dismiss")
async def dismiss_suggestion(body: DismissSuggestion, st: AppState = Depends(state)) -> list[dict[str, Any]]:
    """Dismiss (or restore) a suggestion group. Stored on the runs that made it; it holds for later runs
    of the same system too. Returns the groups as they are now."""
    wanted = "pending" if body.dismissed else "dismissed"
    async with st.db.write() as s:
        groups = await _groups(s, body.project_id)
        group = next((g for g in groups if g["id"] == body.id and g["state"] == wanted), None)
        if group is None:
            raise not_found("Suggestion not found")
        keys = {m["key"] for m in group["members"]}
        if body.keys is not None:
            keys &= set(body.keys)
        made_by = {m["run_id"] for m in group["members"]}
        rows = list((await suggestions.project_runs(s, body.project_id)).values())
        scopes = {suggestions.scope_of(r) for r in rows if r["id"] in made_by}
        for run in rows:
            have = run["dismissed_suggestions"]
            if body.dismissed:
                mine = keys & {m["key"] for m in group["members"] if m["run_id"] == run["id"]}
                new = sorted({*have, *mine})
            else:  # a dismissal on any run of the system holds, so restoring clears them all
                same = suggestions.scope_of(run) in scopes
                new = [
                    k
                    for k in have
                    if k not in keys
                    or not (
                        run["id"] in made_by
                        or k.startswith("canary:")
                        or (same and not k.startswith("manual:"))
                    )
                ]
            if new != have:
                await s.execute(update(Run).where(Run.id == run["id"]).values(dismissed_suggestions=new))
        await s.flush()
        return await _groups(s, body.project_id)


@router.get("/-/retests")
async def list_retests(project_id: str, st: AppState = Depends(state)) -> dict[str, dict[str, Any]]:
    """For each finding that can be retested: what its retest runs say (``suggestions.retest``)."""
    async with st.db.session() as s:
        found = await project_findings(s, project_id)
        await suggestions.add_retests(s, found)
    return {f["id"]: f["retest"] for f in found if f["retest"]}


async def _retest(st: AppState, project_id: str, finding_ids: list[str], *, start: bool) -> RetestPlan:
    """Plan one retest run per run behind the findings and (``start``) launch them one after another.
    Everything is planned before anything is created, so the runs and their record appear together."""
    async with st.db.session() as s:
        by_id = {f["id"]: f for f in await project_findings(s, project_id)}
        if unknown := [i for i in finding_ids if i not in by_id]:
            raise bad_request(f"Unknown finding(s) of this project: {', '.join(unknown)}")
        found = [by_id[i] for i in dict.fromkeys(finding_ids)]
        await suggestions.add_retests(s, found)
        runs = await suggestions.retest_runs(s, found)
        skipped: list[RetestSkipped] = []
        wanted: dict[str, list[str]] = {}
        for f in found:
            reason = ""
            if f["retest"] is None or not f["retest"]["rerun_ids"]:
                reason = suggestions.not_retestable(f, runs)
            elif suggestions.still_running(f["retest"]):
                reason = "a retest of it is still running"
            elif gone := f["retest"]["unrepeated"]:
                reason = (
                    f"no recorded exchange of {', '.join(gone)} is left to repeat, so that stays unchecked"
                )
            if reason:
                skipped.append(RetestSkipped(finding_id=f["id"], title=f["title"], reason=reason))
            if f["retest"] and not suggestions.still_running(f["retest"]):
                for run_id in f["retest"]["rerun_ids"]:
                    wanted.setdefault(run_id, []).append(f["id"])
        # One system after the other, each in the order it was first tested.
        order = sorted(wanted, key=lambda i: (suggestions.scope_of(runs[i]), str(runs[i]["created_at"]), i))
        planned: list[RetestRunPlan] = []
        failed: dict[str, str] = {}
        for run_id in order:
            old = runs[run_id]
            try:
                plan, _ = await plan_repeat(s, run_id, project_id=project_id, label="retest", tag="retest")
            except HTTPException as e:
                failed[run_id] = str(e.detail)
                continue
            planned.append(
                RetestRunPlan(
                    of_run_id=run_id,
                    name=old["name"],
                    module=module_label(old["module"]),
                    target_name=old["target_name"] or "",
                    requests=plan.requests,
                    findings=len(wanted[run_id]),
                    warnings=plan.warnings,
                )
            )
    for f in found:
        mine = [i for i in wanted if f["id"] in wanted[i] and i in failed]
        if mine:
            reason = "; ".join(dict.fromkeys(failed[i] for i in mine))
            skipped.append(RetestSkipped(finding_id=f["id"], title=f["title"], reason=reason))
    covered = {i for p in planned for i in wanted[p.of_run_id]}
    out = RetestPlan(
        runs=planned, requests=sum(p.requests for p in planned), findings=len(covered), skipped=skipped
    )
    if not start or not planned:
        return out
    async with st.db.write() as s:
        made: list[str] = []
        entries: dict[str, list[dict[str, Any]]] = {}
        for p in planned:
            plan, create = await plan_repeat(
                s, p.of_run_id, project_id=project_id, label="retest", tag="retest"
            )
            run = await add_run(s, plan, create, await resolve_project(s, project_id))
            made.append(run.id)
            for finding_id in wanted[p.of_run_id]:
                entry = {"run_id": run.id, "of_run_id": p.of_run_id, "at": run.created_at}
                entries.setdefault(finding_id, []).append(entry)
        for finding_id, new in entries.items():
            if f := await s.get(Finding, finding_id):
                f.retests = [*(f.retests or []), *new]
    launch_in_order(st, made)
    return out


@router.post("/-/retest-plan", response_model=RetestPlan)
async def plan_retest(body: RetestRequest, st: AppState = Depends(state)) -> RetestPlan:
    """What retesting these findings would send, and which of them cannot be retested and why."""
    return await _retest(st, body.project_id, body.finding_ids, start=False)


@router.post("/-/retest", response_model=RetestPlan)
async def retest_findings(body: RetestRequest, st: AppState = Depends(state)) -> RetestPlan:
    """Retest several findings at once; findings from the same run share its retest run. Statuses are
    left alone."""
    async with _STARTING:
        return await _retest(st, body.project_id, body.finding_ids, start=True)


@router.post("/{finding_id}/retest", response_model=FindingOut)
async def retest_finding(finding_id: str, st: AppState = Depends(state)) -> dict[str, Any]:
    """Repeat the runs behind the finding with the same snapshots. The finding's status is left alone."""
    async with st.db.session() as s:
        f = await s.get(Finding, finding_id)
        if f is None:
            raise not_found("Finding not found")
        project_id = f.project_id or (await resolve_project(s, None)).id
    async with _STARTING:
        plan = await _retest(st, project_id, [finding_id], start=True)
    if not plan.runs:
        why = plan.skipped[0].reason if plan.skipped else "nothing to repeat"
        raise bad_request(f"This finding cannot be retested: {why}")
    return await get_finding(finding_id, st)


@router.post("", response_model=FindingOut)
async def create_finding(body: FindingIn, st: AppState = Depends(state)) -> dict[str, Any]:
    _check_category(body.category)
    atlas = _clean_atlas(body.atlas)
    agentic = None if body.agentic is None else _clean_agentic(body.agentic)
    vector, score = _rate(body.cvss_vector, body.cvss_score)
    if not body.title.strip():
        raise bad_request("The title cannot be empty")
    async with st.db.write() as s:
        run = await s.get(Run, body.run_id) if body.run_id else None
        if body.run_id and run is None:
            raise bad_request("Run not found")
        rows: list[Result] = []
        if body.result_ids:
            rows = list((await s.execute(select(Result).where(Result.id.in_(body.result_ids)))).scalars())
            unknown = sorted(set(body.result_ids) - {r.id for r in rows})
            if unknown:
                raise bad_request(f"Unknown results: {', '.join(map(str, unknown))}")
            if body.run_id and any(r.run_id != body.run_id for r in rows):
                raise bad_request("Evidence must come from the finding's run")
            # In the order asked for: a report prints the first items.
            order = {rid: i for i, rid in enumerate(body.result_ids)}
            rows.sort(key=lambda r: order[r.id])
        evidence = [result_evidence(r) for r in rows]
        # The run's project, else the one named, else General.
        try:
            project = await resolve_project(s, run.project_id if run and run.project_id else body.project_id)
        except ProjectNotFoundError as e:
            raise bad_request(str(e)) from e
        if run is None:
            await _check_project_evidence(s, rows, project.id)
        involved = {r.run_id for r in rows} | ({run.id} if run else set())
        if body.source != "manual":
            await _check_not_recorded(s, project.id, body.source, involved)
        # A finding over several runs of one system still names that system and its first module.
        sources = [run] if run else []
        if run is None and involved:
            found = {r.id: r for r in (await s.execute(select(Run).where(Run.id.in_(involved)))).scalars()}
            sources = [found[r.run_id] for r in rows if r.run_id in found]
        names = [str((r.target_snapshot or {}).get("name") or "") for r in sources]
        surfaces = {_surface_name(r) for r in sources}
        modules = list(dict.fromkeys(r.module for r in sources))
        techniques = [t for m in modules or [None] for t in atlas_for(m, body.category)]
        f = Finding(
            project_id=project.id,
            title=body.title.strip(),
            severity=body.severity,
            category=body.category or None,
            status=body.status,
            description=body.description,
            recommendation=body.recommendation,
            run_id=run.id if run else None,
            target_name=name_list(names, 3) or None,
            surface_name=next(iter(surfaces)) if len(surfaces) == 1 else None,
            module=modules[0] if modules else None,
            atlas=atlas if atlas is not None else list(dict.fromkeys(techniques)),
            agentic=agentic
            if agentic is not None
            else asi_for(modules, suggestions.source_keys(body.source)),
            cvss_vector=vector,
            cvss_score=score,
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
        sent = body.model_dump(exclude_unset=True)
        if "cvss_vector" in sent or "cvss_score" in sent:
            vector = f.cvss_vector or "" if sent.get("cvss_vector") is None else sent["cvss_vector"]
            # A typed score belongs to its vector: a new vector needs a new one.
            kept = f.cvss_score if vector.strip() == (f.cvss_vector or "") else None
            f.cvss_vector, f.cvss_score = _rate(vector, sent.get("cvss_score", kept))
        for field, value in sent.items():
            if field in ("cvss_vector", "cvss_score"):
                continue
            if field == "category":
                f.category = value or None
            elif field == "atlas":
                f.atlas = _clean_atlas(value or [])
            elif field == "agentic":
                f.agentic = _clean_agentic(value or [])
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
            raise bad_request(f"Unknown results: {', '.join(map(str, unknown))}")
        if f.run_id:
            # Replies of a replay (Send Again) of the finding's run back the finding too.
            for run_id in {r.run_id for r in rows} - {f.run_id}:
                other = await s.get(Run, run_id)
                if other is None or (other.params or {}).get("replay_of", {}).get("run_id") != f.run_id:
                    raise bad_request("Evidence must come from the finding's run")
        else:
            await _check_project_evidence(s, rows, f.project_id)
        have = evidence_keys(f.evidence)
        new = [result_evidence(r) for r in rows if (r.run_id, r.id) not in have]
        f.evidence = [*(f.evidence or []), *new]
        f.updated_at = now_iso()
        run = await s.get(Run, f.run_id) if f.run_id else None
        return finding_dict(f, run.name if run else None)


@router.post("/{finding_id}/suggestions", response_model=FindingOut)
async def add_suggestion(
    finding_id: str, body: SuggestionRef, st: AppState = Depends(state)
) -> dict[str, Any]:
    """Add a suggestion group to an existing finding: its evidence is copied and the finding records its
    keys, so it stops waiting. Severity and text stay as the researcher wrote them."""
    async with st.db.write() as s:
        f = await s.get(Finding, finding_id)
        if f is None:
            raise not_found("Finding not found")
        groups = await _groups(s, f.project_id or "")
        group = next((g for g in groups if g["id"] == body.id and g["state"] == "pending"), None)
        if group is None:
            raise not_found("Suggestion not found")
        draft = group["draft"]
        rows = (await s.execute(select(Result).where(Result.id.in_(draft["result_ids"])))).scalars().all()
        order = {rid: i for i, rid in enumerate(draft["result_ids"])}
        have = evidence_keys(f.evidence)
        new = sorted((r for r in rows if (r.run_id, r.id) not in have), key=lambda r: order[r.id])
        f.evidence = [*(f.evidence or []), *(result_evidence(r) for r in new)]
        keys = [*suggestions.source_keys(f.source), *suggestions.source_keys(draft["source"])]
        f.source = "\n".join(dict.fromkeys(keys))
        # With evidence of another run the finding no longer belongs to one run.
        if f.run_id and any(r.run_id != f.run_id for r in rows):
            f.run_id = None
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
    """Suggestion keys of a run that a finding already records (the UI marks those Added)."""
    async with st.db.session() as s:
        out: set[str] = set()
        for source in (await s.execute(select(Finding.source).where(Finding.run_id == run_id))).scalars():
            out.update(suggestions.source_keys(source))
        run = await s.get(Run, run_id)
        if run is not None and run.project_id:
            runs = await suggestions.project_runs(s, run.project_id)
            found = await project_findings(s, run.project_id)
            keys = {k for f in found for k in suggestions.source_keys(f["source"])}
            out |= {k for k in keys if suggestions.covering(runs[run.id], k, found, runs)}
        return sorted(out)
