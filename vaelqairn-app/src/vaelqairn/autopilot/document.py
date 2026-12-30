"""The Document phase: the test log as a note of the project, with what was not tested and why."""

from __future__ import annotations

from vaelqairn import registry
from vaelqairn.autopilot import given, prompts, roles, spill
from vaelqairn.autopilot.accounts import rows_of
from vaelqairn.autopilot.actions import Overview
from vaelqairn.autopilot.flight import Flight
from vaelqairn.autopilot.journal import account_dict
from vaelqairn.autopilot.profile import profile_of
from vaelqairn.autopilot.session_log import test_log
from vaelqairn.autopilot.testing import result_rows
from vaelqairn.models import Note, Project
from vaelqairn.secrets import redact_nested
from vaelqairn.util import now_iso


def _not_tested(f: Flight, why: str) -> list[dict[str, str]]:
    """What did not run, with the reason: tests of the plan left over, and the security modules that cannot run
    here or that nobody chose."""
    ran = {(t["module"], t["target_id"]) for t in f.plan if t["status"] == "done"}
    out: dict[tuple[str, str], str] = {}
    for t in f.plan:
        key = (t["module"], t["target_id"])
        if t["status"] != "done" and key not in ran:
            out[key] = t["reason"] if t["status"] == "skipped" else why
    for o in f.options.values():
        if o.category == "security" and o.key not in ran:
            out.setdefault(o.key, o.blocked or "Not chosen for the plan.")
    return [{"module": m, "target_id": t, "reason": reason} for (m, t), reason in out.items()]


async def _overview(f: Flight) -> str:
    text = await f.decide(
        "Write the Overview",
        prompts.overview_prompt(
            {
                "application": f.session.app_model,
                "targets": {t.alias: t.name for t in f.targets},
                "results": result_rows(f),
                "not_tested": f.state.get("not_tested") or [],
            },
            [],
        ),
        (Overview,),
        lambda a: a.text,
        describe=lambda _t: ("Wrote the Overview", "", {}),
    )
    return text or ""


async def document(f: Flight, *, ended: str = "", with_planner: bool = True) -> None:
    """The test log as a note of the project, marked for the report. ``ended``: why testing stopped early."""
    f.state["not_tested"] = _not_tested(f, ended or str(f.state.get("finish_reason") or "Not chosen."))
    if f.web:
        for t in f.plan:  # what is still open now stays so: the matrix says why
            if t["source"] == spill.SOURCE and t["status"] == "planned":
                t.update(status="skipped", reason=ended or "The session ended before this test.")
        await spill.update(f)
        await roles.update(f)
    overview = await _overview(f) if with_planner and any(t["status"] == "done" for t in f.plan) else ""
    async with f.db.session() as s:
        project = await s.get(Project, f.session.project_id)
    if project is None:
        return
    session = {
        "targets": [{"id": t.id, "name": t.name} for t in f.targets],
        "settings": redact_nested(f.session.settings),
        "usage": f.usage(),
        "app_model": f.session.app_model,
        "app_corrected": f.session.app_corrected,
        "plan": f.plan,
        "rules_only": f.rules_only,
        "site": f.state.get("site"),
        "accounts": [account_dict(a) for a in (await rows_of(f)).values()],
        "matrix": f.state.get("matrix") or [],
        "roles": f.state.get("roles") or [],
        "prompt_sets": given.outcomes(f, f.given or await given.load(f)),
    }
    body = test_log(
        session,
        overview=overview,
        planner=f.planner_name,
        profile=[
            {"module": m, "target_id": t.id, "result": p["result"]}
            for t in f.targets
            for m, p in profile_of(f, t.id).items()
        ],
        not_tested=f.state["not_tested"],
        owasp={cls.id: list(cls.owasp) for cls in registry.MODULES.values()},
    )
    if ended:
        body = f"*Testing ended early: {ended}*\n\n{body}"
    body = f.journal.clean(body)
    async with f.db.write() as s:
        note = await s.get(Note, f.session.note_id) if f.session.note_id else None
        if note is None:
            note = Note(project_id=f.session.project_id, in_report=True)
            s.add(note)
        note.title, note.body, note.updated_at = (
            f"Autopilot Test Log: {f.session.name}"[:300],
            body,
            now_iso(),
        )
        await s.flush()
    await f.journal.step(
        "note",
        "Wrote the Test Log",
        reason="A note of the project, marked for the report. Edit it as you like.",
        detail={"note_id": note.id},
    )
    await f.save(note_id=note.id)
