"""What is known about a target across projects: what runs found out about it, and its findings that still stand. The target's
page draws its map from this (what is behind the system) and from its surfaces and outline (how it is reached)."""

from __future__ import annotations

from collections import Counter

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn.knowledge import found_on, side_of
from vaelqairn.models import Finding, KnowledgeEntry, Run

#: Values shown per entry; ``count`` says how many there are.
SHOWN = 12
#: Kinds that say nothing about how the system is built: what worked against it, what was planted in it.
_NOT_THE_SYSTEM = frozenset({"technique", "marker"})


class Known(BaseModel):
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


class TargetProfile(BaseModel):
    known: list[Known] = Field(default_factory=list)
    #: Findings from its runs that still stand (open or confirmed), by severity.
    findings: dict[str, int] = Field(default_factory=dict)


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
    known = [
        Known(
            kind=e.kind,
            label=e.label or e.name,
            values=[]
            if side_of(e.kind) == "of" and e.kind != "document"
            else [v[:200] for v in e.values[:SHOWN]],
            count=len(e.values),
            verified=e.verified,
            suggested=e.status == "suggested",
            project_id=e.project_id,
        )
        for e in entries
        if target_id in places[e.id] or e.target_id == target_id
    ]
    severities = await s.execute(
        select(Finding.severity)
        .join(Run, Run.id == Finding.run_id)
        .where(Run.target_id == target_id, Finding.status.in_(("open", "confirmed")))
    )
    return TargetProfile(known=known, findings=dict(Counter(severities.scalars())))
