"""Gathering what a project's report shows, in the form :mod:`~vaelqairn.export.report.html_report` and
:mod:`~vaelqairn.export.report.markdown_report` render."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select

from vaelqairn import canaries, registry
from vaelqairn.attachments import IMAGE_TYPES, assign_paths
from vaelqairn.autopilot import application
from vaelqairn.db import Database
from vaelqairn.engine.errors import NotFoundError
from vaelqairn.export.report.content import agentic_coverage, owasp_coverage
from vaelqairn.export.report.provenance import add_provenance, describe_sources
from vaelqairn.knowledge import entry_dict, found_on, project_entries
from vaelqairn.models import Attachment, Target
from vaelqairn.notes import project_notes
from vaelqairn.schemas import ProjectOut
from vaelqairn.serialize import project_findings, run_with_results
from vaelqairn.tool_drift import add_drift_to_report
from vaelqairn.usage import project_usage


@dataclass
class ReportData:
    """Everything one report of a project is made of."""

    #: The project itself, without its runs.
    project: dict[str, Any]
    #: The runs in the report, in its order, each with the results it shows.
    runs: list[tuple[dict[str, Any], list[dict[str, Any]]]]
    findings: list[dict[str, Any]]
    #: Every note and every confirmed knowledge entry of the project, also those the report leaves out.
    notes: list[dict[str, Any]]
    knowledge: list[dict[str, Any]]
    applications: list[dict[str, Any]]
    #: The other arguments of the renderers.
    extras: dict[str, Any] = field(default_factory=dict)


async def load_report(
    db: Database, project: ProjectOut, *, results_per_run: int, findings_only: bool
) -> ReportData:
    """The report of ``project`` with at most ``results_per_run`` results of each run
    (``findings_only``: a report without the runs' own sections). ``NotFoundError``: a run was deleted
    meanwhile."""
    project_id = project.id
    pdict = project.model_dump(exclude={"runs"})
    # Only the filled fields: a project without any exports as before.
    if filled := {k: v for k, v in pdict.pop("engagement").items() if v}:
        pdict["engagement"] = filled
    loaded: list[tuple[dict[str, Any], list[dict[str, Any]]]] = []
    for member in project.runs or []:
        if not member.in_report:
            continue
        found_run = await run_with_results(db, member.run.id, limit=results_per_run, full=False)
        if found_run is None:
            raise NotFoundError("Run not found")
        loaded.append(found_run)
    run_dicts = [rd for rd, _ in loaded]
    async with db.session() as s:
        await add_drift_to_report(s, run_dicts)
        found = await project_findings(s, project_id)
        # How each finding was found (method, detection, run context, transcripts, reproduction).
        await add_provenance(s, found)
    module_owasp = {m.id: list(m.owasp) for m in registry.MODULES.values()}
    security = bool(found) or any(module_owasp.get(rd["module"]) for rd in run_dicts)
    extras: dict[str, Any] = (
        {
            "findings": found,
            "coverage": owasp_coverage(run_dicts, found, module_owasp),
            "agentic": agentic_coverage(run_dicts, found),
        }
        if security
        else {}
    )
    extras["findings_only"] = findings_only
    assign_paths(found)
    if project.canaries and (planted := await canaries.project_report(db, project_id)):
        async with db.session() as s:
            names = dict((await s.execute(select(Target.id, Target.name))).all())
        titles = {f["id"]: f["title"] for f in found}
        extras["canaries"] = canaries.report_rows(planted, names, titles)
    extras["usage"] = await project_usage(db, project_id)
    async with db.session() as s:
        notes = await project_notes(s, project_id)
        applications, printed = await application.for_report(
            s, project_id, [n for n in notes if n["in_report"]]
        )
    extras["applications"], extras["notes"] = applications, printed
    async with db.session() as s:
        rows = await project_entries(s, project_id, statuses=("confirmed",))
        texts = await describe_sources(s, [dict(e.source or {}) for e in rows])
        found_at = await found_on(s, rows)
        all_ids = {tid for ids in found_at.values() for tid in ids}
        q = select(Target.id, Target.name).where(Target.id.in_(all_ids))
        known_targets = dict((await s.execute(q)).all())
        knowledge = [
            {
                **entry_dict(e),
                "source_text": t,
                "found_on": [
                    {"id": tid, "name": known_targets.get(tid, "Deleted Target")} for tid in found_at[e.id]
                ],
            }
            for e, t in zip(rows, texts, strict=True)
        ]
    extras["knowledge"] = [e for e in knowledge if e["in_report"]]
    return ReportData(pdict, loaded, found, notes, knowledge, applications, extras)


async def finding_images(db: Database, findings: list[dict[str, Any]]) -> dict[str, bytes]:
    """The bytes of the images on these findings, by attachment id."""
    ids = [a["id"] for f in findings for a in f["attachments"] if a["media_type"] in IMAGE_TYPES]
    if not ids:
        return {}
    async with db.session() as s:
        rows = await s.execute(select(Attachment.id, Attachment.data).where(Attachment.id.in_(ids)))
        return {row.id: row.data for row in rows}
