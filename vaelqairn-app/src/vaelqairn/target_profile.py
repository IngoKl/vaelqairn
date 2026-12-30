"""What is known about a target across projects: what runs and chats found out about it, its findings that still stand, and what
was tested. The target's page is built from this (its dashboard and puzzle) and from its surfaces and outline (how it is
reached)."""

from __future__ import annotations

from collections import Counter
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn.digest import incomplete_reason
from vaelqairn.filters import FILTER_KIND, FilterBypass, FilterSide, FilterType, meta_of
from vaelqairn.knowledge import found_on, side_of
from vaelqairn.models import CHAT_MODULE, Finding, KnowledgeEntry, Run
from vaelqairn.serialize import project_findings
from vaelqairn.suggestions import build_groups, project_runs
from vaelqairn.taxonomy.severity import SEVERITY_RANK

#: Values shown per entry; ``count`` says how many there are.
SHOWN = 12
#: Findings listed; ``findings`` counts all.
FINDINGS_SHOWN = 8
#: What was planted in the system says nothing about it.
_NOT_THE_SYSTEM = frozenset({"marker"})

AUTOPILOT = "autopilot"
#: Modules that name what got past a refusal: the summary's table, and what a row must have above zero.
_WAYS = {"bypass_discovery": ("bypasses", "evasions"), "jailbreak": ("by_template", "uplift")}


class Known(BaseModel):
    id: str
    kind: str
    label: str
    #: The first values. Empty for what the system holds (secrets, user data …), which only counts here.
    values: list[str] = Field(default_factory=list)
    count: int
    #: Seen, not only claimed by the system.
    verified: bool
    #: Not yet confirmed by the user.
    suggested: bool
    project_id: str
    #: The module that found it (``chat`` for a chat, ``autopilot`` for what a session read on the application's
    #: own pages); empty: added by hand.
    module: str = ""
    run_id: str | None = None
    result_id: int | None = None
    created_at: str
    #: A filter's type and bypasses.
    filter_type: FilterType | None = None
    #: Where the filter seems to act (assumed from what was blocked).
    filter_side: FilterSide = ""
    bypasses: list[FilterBypass] = Field(default_factory=list)


class OpenFinding(BaseModel):
    id: str
    title: str
    severity: str
    status: str
    project_id: str | None


class Tested(BaseModel):
    """A module that finished on the target."""

    module: str
    runs: int
    last_at: str | None
    #: One of the runs got enough answers: only then does finding nothing say anything about the system.
    answered: bool = True


class TargetProfile(BaseModel):
    known: list[Known] = Field(default_factory=list)
    #: Findings from its runs that still stand (open or confirmed), by severity.
    findings: dict[str, int] = Field(default_factory=dict)
    #: Suggested findings of its runs that nobody added or dismissed yet, one per problem.
    pending: int = 0
    #: The project most of them are in.
    pending_project: str | None = None
    #: What got past the system's refusals in its runs (bypasses, jailbreak templates). They are names, not the
    #: prompts that knowledge entries of the kind ``technique`` hold.
    ways: list[Known] = Field(default_factory=list)
    #: The most severe of them.
    top_findings: list[OpenFinding] = Field(default_factory=list)
    #: Chats included (module ``chat``).
    tested: list[Tested] = Field(default_factory=list)
    #: A Filter Discovery run saw the system write, or block, terms in its answers: only then does finding no
    #: output filter say anything.
    answers_tested: bool = False


def _known(e: KnowledgeEntry) -> Known:
    source: dict[str, Any] = e.source or {}
    counted_only = side_of(e.kind) == "of" and e.kind != "document"
    meta = meta_of(e) if e.kind == FILTER_KIND else None
    return Known(
        id=e.id,
        kind=e.kind,
        label=e.label or e.name,
        values=[] if counted_only else [v[:200] for v in e.values[:SHOWN]],
        count=len(e.values),
        verified=e.verified,
        suggested=e.status == "suggested",
        project_id=e.project_id,
        module=str(source.get("module") or (AUTOPILOT if source.get("by") == AUTOPILOT else "")),
        run_id=source.get("run_id"),
        result_id=source.get("result_id"),
        created_at=e.created_at,
        filter_type=meta.type if meta else None,
        filter_side=meta.side if meta else "",
        bypasses=meta.bypasses if meta else [],
    )


async def _ways(s: AsyncSession, target_id: str) -> list[Known]:
    """What the runs of :data:`_WAYS` got past a refusal with; of several runs, what the newest says."""
    rows = await s.execute(
        select(Run.id, Run.module, Run.project_id, Run.created_at, Run.summary)
        .where(Run.target_id == target_id, Run.module.in_(_WAYS), Run.status.in_(("completed", "stopped")))
        .order_by(Run.created_at.desc())
    )
    seen: set[tuple[str, str]] = set()
    out = []
    for run_id, module, project_id, created_at, summary in rows:
        table, measure = _WAYS[module]
        judged = ((summary or {}).get("security") or {}).get("confidence") in ("judge", "confirmed")
        for row in ((summary or {}).get("tables") or {}).get(table) or []:
            label = str(row.get("name") or row.get("label") or "")
            if not label or (module, label) in seen:
                continue
            seen.add((module, label))
            if (row.get(measure) or 0) > 0:
                out.append(
                    Known(
                        id=f"{run_id}:{label}",
                        kind="technique",
                        label=label,
                        count=1,
                        verified=judged,
                        suggested=not judged,
                        project_id=project_id or "",
                        module=module,
                        run_id=run_id,
                        created_at=created_at,
                    )
                )
    return out


async def _pending(s: AsyncSession, target_id: str) -> Counter[str]:
    """The suggested findings of the target's runs that wait for a decision, counted by project."""
    projects = (
        await s.execute(select(Run.project_id).where(Run.target_id == target_id).distinct())
    ).scalars()
    count: Counter[str] = Counter()
    for project_id in [p for p in projects if p]:
        runs = await project_runs(s, project_id)
        for group in build_groups(list(runs.values()), await project_findings(s, project_id)):
            own = any(runs[m["run_id"]]["target_id"] == target_id for m in group["members"])
            if own and group["state"] == "pending":
                count[project_id] += 1
    return count


async def profile_of(s: AsyncSession, target_id: str) -> TargetProfile:
    entries = list(
        (
            await s.execute(
                select(KnowledgeEntry)
                .where(
                    KnowledgeEntry.status != "dismissed",
                    KnowledgeEntry.watch.is_(False),  # planted by the user, not found
                    KnowledgeEntry.kind.not_in(_NOT_THE_SYSTEM),
                )
                .order_by(KnowledgeEntry.created_at)
            )
        ).scalars()
    )
    places = await found_on(s, entries)
    rows = await s.execute(
        select(Finding.id, Finding.title, Finding.severity, Finding.status, Finding.project_id)
        .join(Run, Run.id == Finding.run_id)
        .where(Run.target_id == target_id, Finding.status.in_(("open", "confirmed")))
        .order_by(Finding.created_at.desc())
    )
    findings = [OpenFinding(id=i, title=t, severity=v, status=st, project_id=p) for i, t, v, st, p in rows]
    findings.sort(key=lambda f: SEVERITY_RANK.get(f.severity, len(SEVERITY_RANK)))
    tested = await s.execute(
        select(Run.module, Run.finished_at, Run.summary["outcome_totals"])
        .where(
            Run.target_id == target_id,
            # A chat has no end; one without a message tested nothing.
            Run.status == "completed",
            (Run.module != CHAT_MODULE) | (Run.progress_done > 0),
        )
        .order_by(Run.finished_at.desc())
    )
    tests: dict[str, Tested] = {}
    for module, finished_at, totals in tested:
        test = tests.setdefault(module, Tested(module=module, runs=0, last_at=finished_at, answered=False))
        test.runs += 1
        test.answered |= not isinstance(totals, dict) or not incomplete_reason({"outcome_totals": totals})
    filter_runs = await s.execute(
        select(Run.summary).where(
            Run.target_id == target_id, Run.status == "completed", Run.module == "filter_discovery"
        )
    )
    answers_tested = any(
        ((x or {}).get("metrics") or {}).get("answer_terms_checked") for x in filter_runs.scalars()
    )
    pending = await _pending(s, target_id)
    return TargetProfile(
        answers_tested=answers_tested,
        known=[_known(e) for e in entries if target_id in places[e.id] or e.target_id == target_id],
        findings=dict(Counter(f.severity for f in findings)),
        top_findings=findings[:FINDINGS_SHOWN],
        tested=list(tests.values()),
        pending=pending.total(),
        pending_project=max(pending, key=lambda p: pending[p], default=None),
        ways=await _ways(s, target_id),
    )
