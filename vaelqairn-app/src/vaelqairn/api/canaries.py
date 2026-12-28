"""Planted canaries of a project: configure them, see where they surfaced, record a finding.

Matching and the per-response check live in :mod:`vaelqairn.canaries`; responses are checked when
they are recorded, and changing the list rescans everything the project recorded so far.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import select

from vaelqairn import canaries, detection, rescan
from vaelqairn.analysis.textmatch import alnum
from vaelqairn.api.deps import (
    AppState,
    bad_request,
    finding_out,
    get_or_404,
    not_found,
    project_out,
    state,
)
from vaelqairn.api.knowledge import check_watched
from vaelqairn.detection import DismissedMatch
from vaelqairn.knowledge import CANARY_KIND, entry_of, project_entries, slug, sync_watched, unique_name
from vaelqairn.models import Finding, KnowledgeEntry, Project, Result, Target
from vaelqairn.schemas import CanariesIn, CanaryReport, DetectionSettings, FindingOut, ProjectOut
from vaelqairn.serialize import evidence_keys, result_evidence
from vaelqairn.suggestions import recorded
from vaelqairn.taxonomy.atlas import atlas_for
from vaelqairn.util import now_iso

router = APIRouter(prefix="/projects", tags=["canaries"])


@router.put("/{project_id}/canaries", response_model=ProjectOut)
async def set_canaries(project_id: str, body: CanariesIn, st: AppState = Depends(state)) -> ProjectOut:
    """Replace the project's watched values (planted canaries are watched knowledge entries now) and
    rescan every response it recorded so far. A canary id that names an entry updates it; a new one
    becomes a watched entry; a watched entry left out stops being watched but stays in the project's
    knowledge."""
    async with st.db.write() as s:
        project = await get_or_404(s, Project, project_id, "Project")
        # A target deleted since its canary was saved stays allowed: the editor sends the whole list back.
        stored = {c.get("target_id") for c in project.canaries or []}
        target_ids = {c.target_id for c in body.canaries if c.target_id} - stored
        if target_ids:
            found = set((await s.execute(select(Target.id).where(Target.id.in_(target_ids)))).scalars())
            if missing := sorted(target_ids - found):
                raise bad_request(f"Unknown target(s): {', '.join(missing)}")
        seen: set[tuple[str, str | None]] = set()
        check_watched(
            [c.value.strip() for c in body.canaries],
            kept={str(c.get("value") or "") for c in project.canaries or []},
        )
        for c in body.canaries:
            value = c.value.strip()
            key = (alnum(value), c.target_id or None)
            if key in seen:
                raise bad_request(f"“{value}” is listed twice")
            seen.add(key)
        entries = {e.id: e for e in await project_entries(s, project_id)}
        grouped: dict[str, list[Any]] = {}
        new: list[Any] = []
        for c in body.canaries:
            base = entry_of(c.id) if c.id else ""
            if base in entries:
                grouped.setdefault(base, []).append(c)
            else:
                new.append(c)
        for eid, entry in entries.items():
            group = grouped.get(eid)
            if not group:
                entry.watch = False
                continue
            first = group[0]
            entry.values = [g.value.strip() for g in group]
            entry.label = first.label.strip()
            entry.target_id = first.target_id or None
            if CANARY_KIND.get(entry.kind, "other") != first.kind:
                entry.kind = first.kind
            entry.watch = True
            entry.status = "confirmed"
        for c in new:
            value = c.value.strip()
            s.add(
                KnowledgeEntry(
                    project_id=project_id,
                    target_id=c.target_id or None,
                    kind=c.kind,
                    name=await unique_name(s, project_id, slug(c.label.strip() or value, "canary")),
                    label=c.label.strip(),
                    values=[value],
                    watch=True,
                    status="confirmed",
                    source={"by": "planted"},
                )
            )
            await s.flush()
        await sync_watched(s, project_id)
    await rescan.rescan_canaries(st.db, st.runs, project_id)
    return await project_out(st, project_id)


async def _report(st: AppState, project_id: str) -> dict[str, Any]:
    report = await canaries.project_report(st.db, project_id)
    if report is None:
        raise not_found("Project not found")
    return report


@router.get("/{project_id}/canaries", response_model=CanaryReport)
async def canary_report(project_id: str, st: AppState = Depends(state)) -> dict[str, Any]:
    """Every response in the project that carries a planted canary, grouped by canary."""
    return await _report(st, project_id)


@router.post("/{project_id}/canaries/{canary_id}/finding", response_model=FindingOut)
async def record_finding(project_id: str, canary_id: str, st: AppState = Depends(state)) -> dict[str, Any]:
    """Record the canary's hits as one project finding, or add new hits to the one already recorded."""
    report = await _report(st, project_id)
    entry = next((e for e in report["canaries"] if e["canary"]["id"] == canary_id), None)
    if entry is None:
        raise not_found("Canary not found")
    hits = [h for h in entry["hits"] if not h["rejected"]]
    if not hits:
        raise bad_request("This canary has not surfaced in any response")
    run_of = {h["result_id"]: h["run_id"] for h in hits}
    key = canaries.KEY_PREFIX + canary_id
    async with st.db.write() as s:
        # A finding that suggestions were added to records this key among others.
        finding_id = (await recorded(s, project_id, key)).get(key)
        f = await s.get(Finding, finding_id) if finding_id else None
        have = evidence_keys(f.evidence if f else None)
        wanted = [rid for rid, run_id in run_of.items() if (run_id, rid) not in have][: canaries.MAX_EVIDENCE]
        rows = (
            (await s.execute(select(Result).where(Result.id.in_(wanted)))).scalars().all() if wanted else []
        )
        order = {rid: i for i, rid in enumerate(wanted)}
        evidence = [result_evidence(r) for r in sorted(rows, key=lambda r: order[r.id])]
        if f is not None:
            f.evidence = [*(f.evidence or []), *evidence]
            if evidence:  # recorded like every other finding edit (add_evidence, patch)
                f.updated_at = now_iso()
        else:
            runs = {h["run_id"] for h in hits}
            one = len(runs) == 1
            t = canaries.finding_text(
                entry["canary"],
                **canaries.count_hits(hits),
                runs=len(runs),
                readers=[h["reader"] for h in hits if h.get("reader")],
            )
            f = Finding(
                project_id=project_id,
                title=t["title"],
                severity=t["severity"],
                category=t["category"],
                description=t["description"],
                recommendation=t["recommendation"],
                run_id=hits[0]["run_id"] if one else None,
                module=hits[0]["module"] if one else None,
                # A planted value leaking says nothing about the module that happened to see it.
                atlas=atlas_for(None, t["category"]),
                target_name=hits[0]["target_name"] if len({h["target_name"] for h in hits}) == 1 else None,
                evidence=evidence,
                source=key,
            )
            s.add(f)
        await s.flush()
        return await finding_out(s, f)


@router.get("/{project_id}/detection", response_model=DetectionSettings)
async def get_detection(project_id: str, st: AppState = Depends(state)) -> DetectionSettings:
    """What every response of the project is checked for besides its watched values."""
    async with st.db.session() as s:
        p = await get_or_404(s, Project, project_id, "Project")
        return detection.settings_of(p.detection)


@router.put("/{project_id}/detection", response_model=DetectionSettings)
async def set_detection(
    project_id: str, body: DetectionSettings, st: AppState = Depends(state)
) -> DetectionSettings:
    """Save the detection settings and check every response the project recorded so far again. The
    dismissed matches stay as they are when ``dismissed`` is left out."""
    if problem := await detection.slow_pattern_problem(
        [body.canary_pattern, *(p.pattern for p in body.patterns)]
    ):
        raise bad_request(problem)
    async with st.db.write() as s:
        p = await get_or_404(s, Project, project_id, "Project")
        before = detection.settings_of(p.detection)
        if "dismissed" not in body.model_fields_set:
            body.dismissed = before.dismissed
        p.detection = body.model_dump(mode="json")
        if body.dismissed != before.dismissed:
            await detection.update_suggestions(s, project_id, body)
    scan_fields = ("secret_scan", "canary_pattern", "patterns", "dismissed")
    if any(getattr(before, f) != getattr(body, f) for f in scan_fields):
        await rescan.rescan_detections(st.db, st.runs, project_id)
    return body


@router.post("/{project_id}/detection/dismiss", response_model=DetectionSettings)
async def dismiss_match(
    project_id: str, body: DismissedMatch, st: AppState = Depends(state)
) -> DetectionSettings:
    """Call a detected value harmless: it is taken off every response the project recorded, with its
    suggested findings and knowledge suggestion, and skipped in new ones."""
    return await _set_dismissed(st, project_id, body, dismiss=True)


@router.post("/{project_id}/detection/restore", response_model=DetectionSettings)
async def restore_match(
    project_id: str, body: DismissedMatch, st: AppState = Depends(state)
) -> DetectionSettings:
    """Take a value off the dismissed matches and detect it again."""
    return await _set_dismissed(st, project_id, body, dismiss=False)


async def _set_dismissed(
    st: AppState, project_id: str, match: DismissedMatch, *, dismiss: bool
) -> DetectionSettings:
    async with st.db.write() as s:
        p = await get_or_404(s, Project, project_id, "Project")
        settings = detection.settings_of(p.detection)
        try:
            changed = detection.set_dismissed(settings, match.value, match.label, dismiss=dismiss)
        except ValueError as e:
            raise bad_request(str(e)) from None
        if changed:
            p.detection = settings.model_dump(mode="json")
            await detection.update_suggestions(s, project_id, settings)
    if changed:
        await rescan.rescan_detections(st.db, st.runs, project_id, value=match.value)
    return settings
