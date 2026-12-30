"""What a session takes the application to be (its App Model), for the test log and the project's report.

The planner writes it, so it can be wrong: the assessor may correct it, and leave it out of the report."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn.models import AutopilotSession, Note, Target, now_iso
from vaelqairn.secrets import redact_url

FACTS = (("purpose", "Purpose"), ("audience", "Audience"), ("language", "Language"))
LISTS = (
    ("roles", "Roles"),
    ("data", "Data"),
    ("tools", "Tools"),
    ("trust_boundaries", "Trust Boundaries"),
    ("assets", "Assets"),
    ("rules", "Its Rules"),
    ("open_questions", "Open Questions"),
)


def source_text(*, rules_only: bool, corrected: bool) -> str:
    """Where the description comes from, for its reader."""
    if corrected:
        return "Described during the assessment and corrected by the assessor."
    if rules_only:
        return "Taken from what the profile of the assistants found. Not verified."
    return (
        "Written by a language model from what the assessment saw and what the assistants said. Not verified."
    )


def note_section(model: dict[str, Any], *, rules_only: bool, corrected: bool) -> str:
    """The description as a section of the test log ("" when it says nothing)."""
    lines = [
        *(f"* **{label}:** {model[k]}" for k, label in FACTS if model.get(k)),
        *(f"* **{label}:** {'; '.join(model[k])}" for k, label in LISTS if model.get(k)),
    ]
    if not lines:
        return ""
    source = source_text(rules_only=rules_only, corrected=corrected)
    return "\n\n".join(["## The Application", f"*{source}*", "\n".join(lines)])


def _rules_only(session: AutopilotSession) -> bool:
    return bool((session.state or {}).get("rules_only"))


def section_of(session: AutopilotSession) -> str:
    return note_section(
        session.app_model or {}, rules_only=_rules_only(session), corrected=session.app_corrected
    )


def _address(session: AutopilotSession) -> str:
    return redact_url(str(((session.settings or {}).get("web") or {}).get("url") or ""))


def _same_application(a: AutopilotSession, b: AutopilotSession) -> bool:
    if (url := _address(a)) and url == _address(b):
        return True
    return bool(set(a.target_ids or []) & set(b.target_ids or []))


async def _with_description(s: AsyncSession, project_id: str) -> list[AutopilotSession]:
    q = (
        select(AutopilotSession)
        .where(AutopilotSession.project_id == project_id)
        .order_by(AutopilotSession.created_at)
    )
    return [x for x in (await s.scalars(q)).all() if x.app_model]


def _in_report(sessions: list[AutopilotSession]) -> list[AutopilotSession]:
    return [x for x in sessions if x.app_in_report is not False]


async def take_over(s: AsyncSession, session: AutopilotSession) -> bool:
    """The report describes each application once. A new description takes the place of an earlier session's,
    unless the assessor corrected that one: then the new one stays out of the report (``False``)."""
    earlier = [
        x
        for x in _in_report(await _with_description(s, session.project_id))
        if x.id != session.id and _same_application(x, session)
    ]
    if any(x.app_corrected for x in earlier):
        return False
    for x in earlier:
        x.app_in_report = False
    return True


async def update_note(s: AsyncSession, session: AutopilotSession, old: str) -> None:
    """Put a corrected description into the test log, unless its text there was edited by hand."""
    note = await s.get(Note, session.note_id) if session.note_id else None
    if note is not None and old and old in note.body:
        note.body = note.body.replace(old, section_of(session), 1)
        note.updated_at = now_iso()


async def for_report(
    s: AsyncSession, project_id: str, notes: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """The applications the report describes, and its ``notes`` without the text in their test logs: it is in
    the report's own section, or the assessor left it out."""
    every = await _with_description(s, project_id)
    sessions = _in_report(every)
    ids = {t for x in sessions for t in x.target_ids or []}
    names = dict((await s.execute(select(Target.id, Target.name).where(Target.id.in_(ids)))).all())
    found = []
    for x in sessions:
        if not section_of(x):
            continue
        model = x.app_model or {}
        targets = [names[t] for t in x.target_ids or [] if t in names]
        facts = [("Address", _address(x)), *((label, str(model.get(k) or "")) for k, label in FACTS)]
        lists = [("Assistants Tested", targets), *((label, list(model.get(k) or [])) for k, label in LISTS)]
        found.append(
            {
                "session_id": x.id,
                "name": str(model.get("name") or x.name),
                "source": source_text(rules_only=_rules_only(x), corrected=x.app_corrected),
                "facts": [[label, v] for label, v in facts if v],
                "lists": [[label, v] for label, v in lists if v],
            }
        )
    repeated = {x.note_id: section for x in every if x.note_id and (section := section_of(x))}
    kept = [
        {**n, "body": (n.get("body") or "").replace(repeated[n["id"]] + "\n\n", "", 1)}
        if n.get("id") in repeated
        else n
        for n in notes
    ]
    return found, kept
