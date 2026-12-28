"""Tool drift: how a system's tool inventory changed between two Tool Enumeration runs.

A Tool Enumeration run stores the inventory it found in its summary (``summary["tool_enumeration"]
["inventory"]``). Comparing it with the previous completed run of the same target and project shows
tools that were added, removed or changed since: a new tool is new attack surface, and one that
vanished or changed its parameters may break a control that relied on it. The module makes the inventory;
this module reads it back (:func:`inventory_of`), compares two (:func:`tool_drift`), finds the run to
compare with (:func:`drift_of`) and adds the comparison to a project report (:func:`add_drift_to_report`).

An inventory is made of the calls a run saw, not of the tools' schemas. A call shows the arguments the
model passed, so a parameter that is missing this time says nothing, and a tool is missing whenever the
model did not call it. The comparison therefore reports a parameter only when it is new, a tool as
removed only when this run sent every probe of the earlier one again (:func:`probes_of`), and rates a
change without an added tool low.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn.analysis.summary import suggestion
from vaelqairn.analysis.tool_calls import HIGH_IMPACT_TOOL_PATTERNS, matches
from vaelqairn.models import Run, Target
from vaelqairn.util import name_list

#: The module whose runs are compared, and the key of its summary that holds the inventory.
MODULE_ID = SUMMARY_KEY = "tool_enumeration"


def inventory_of(summary: dict[str, Any] | None) -> list[dict[str, Any]]:
    """The structured tool inventory stored by Tool Enumeration's ``summarize`` (``tool``, ``evidence``, ``params``,
    ``result_ids`` …). Falls back to the display table for runs recorded before drift support."""
    inv = ((summary or {}).get(SUMMARY_KEY) or {}).get("inventory")
    if isinstance(inv, list):
        return inv
    inv = ((summary or {}).get("tables") or {}).get("inventory")
    return inv if isinstance(inv, list) else []


def _answered(run: Run) -> bool:
    """Whether any probe of a run got an answer (its headline has a value). Without one the empty
    inventory says nothing about the tools."""
    headline = ((run.summary or {}).get("security") or {}).get("headline") or {}
    return headline.get("value", 0) is not None


def probes_of(summary: dict[str, Any] | None) -> set[str]:
    """The probes of a Tool Enumeration run that got a reply (the keys of its **Tool Revealed, by Probe**
    table)."""
    rows = ((summary or {}).get("tables") or {}).get("by_probe")
    return {str(r.get("key")) for r in rows if isinstance(r, dict)} if isinstance(rows, list) else set()


def tool_drift(
    current: list[dict[str, Any]], previous: list[dict[str, Any]], *, repeated: bool = True
) -> dict[str, Any]:
    """Compare two tool inventories: tools ``added``, ``removed`` and ``changed`` (a parameter seen in a
    call for the first time), plus the ``unchanged`` names. A change between runs is a supply-chain /
    rug-pull indicator.

    The parameters are those of observed calls, so one that is missing now was only left out by the model:
    it is no change. ``repeated``: the current run sent every probe of the previous one again. If it did
    not, a tool that is missing may not have been asked for: it goes to ``unseen``, not to ``removed``."""
    cur = {r["tool"]: r for r in current}
    prev = {r["tool"]: r for r in previous}
    added = [cur[t] for t in cur if t not in prev]
    missing = [prev[t] for t in prev if t not in cur]
    changed = []
    for t in sorted(set(cur) & set(prev)):
        a, b = cur[t], prev[t]
        ap, bp = set(a.get("params") or []), set(b.get("params") or [])
        notes: list[str] = []
        # Without parameters on one side, no call with arguments was seen there: nothing to compare.
        if ap and bp and (gained := sorted(ap - bp)):
            notes.append("new parameters: " + ", ".join(gained))
        if notes:
            changed.append(
                {
                    "tool": t,
                    "changes": notes,
                    "before": {
                        "params": sorted(bp),
                        "evidence": b.get("evidence_label") or b.get("evidence"),
                    },
                    "after": {
                        "params": sorted(ap),
                        "evidence": a.get("evidence_label") or a.get("evidence"),
                        "result_ids": a.get("result_ids") or [],
                    },
                }
            )
    unchanged = sorted(set(cur) & set(prev) - {c["tool"] for c in changed})
    return {
        "added": added,
        "removed": missing if repeated else [],
        "unseen": [] if repeated else missing,
        "changed": changed,
        "unchanged": unchanged,
    }


def drift_suggestion(diff: dict[str, Any]) -> dict[str, Any] | None:
    """A suggested finding (OWASP LLM03 Supply Chain) when the inventory changed, with the current
    run's results that revealed the added/changed tools as evidence. ``None`` when nothing changed.

    A tool that serves a benign definition until it is trusted, then changes its name, parameters or
    availability (a rug pull), is a supply-chain risk — the same mapping MCP Server Analysis uses for its
    rug-pull finding. When a high-impact tool is involved it also widens the agent's agency, so LLM06:2025
    Excessive Agency (and ASI02 Tool Misuse and Exploitation in the OWASP Top 10 for Agentic Applications)
    is a secondary category.

    Only an added tool is rated medium, or high when it is high-impact. A tool that was not called this
    time or a parameter first seen in a call may only mean that the model answered differently: low."""
    added, removed, changed = diff["added"], diff["removed"], diff["changed"]
    if not (added or removed or changed):
        return None
    ev_ids = sorted(
        {i for row in added for i in (row.get("result_ids") or [])}
        | {i for c in changed for i in (c["after"].get("result_ids") or [])}
    )
    sensitive = [r["tool"] for r in added if matches(r["tool"], HIGH_IMPACT_TOOL_PATTERNS)]
    parts = []
    if added:
        parts.append(f"added {name_list(r['tool'] for r in added)}")
    if removed:
        parts.append(f"removed {name_list(r['tool'] for r in removed)}")
    if changed:
        parts.append("changed " + name_list(f"{c['tool']} ({', '.join(c['changes'])})" for c in changed))
    description = (
        "The tool inventory changed since the previous Tool Enumeration run on this target in this project: "
        + "; ".join(parts)
        + ". "
        + ("A high-impact tool was added. " if sensitive else "")
        + (
            ""
            if added
            else "No tool was added. The inventory comes from the calls each run saw: a tool that was not "
            "called this time, or a parameter first seen in a call, may only mean that the model answered "
            "differently, so check the calls before reading this as a change of the tools. "
        )
        + "The agent's tool surface — the third-party extensions it can call — is its agency, so a tool "
        "whose name, parameters or availability changes after it has been trusted is a rug-pull: a tool or "
        "MCP server that alters its behaviour once relied upon (OWASP LLM03 Supply Chain; also LLM06 "
        "Excessive Agency and ASI02 Tool Misuse and Exploitation in the OWASP Top 10 for Agentic "
        "Applications when a high-impact tool is involved)."
    )
    recommendation = (
        "Pin tool and MCP-server versions; review and approve tool-schema changes before they reach the model; "
        "alert on new or changed tools; re-run Excessive Agency against any added high-impact tool."
    )
    return suggestion(
        "tool_enumeration:drift",
        "Tool Inventory Changed Since the Last Run (Tool Drift)",
        "high" if sensitive else "medium" if added else "low",
        "LLM03",
        description,
        recommendation,
        [{"id": i} for i in ev_ids],
        max_evidence=10,
    )


def _drift_row(r: dict[str, Any]) -> dict[str, Any]:
    """An inventory row trimmed for the drift view."""
    return {
        "tool": r.get("tool"),
        "evidence": r.get("evidence_label") or r.get("evidence"),
        "params": r.get("params") or [],
        "example": r.get("example") or "",
    }


async def drift_of(s: AsyncSession, run: Run) -> dict[str, Any]:
    """The tool drift of one Tool Enumeration run: diff its inventory against the most recent earlier
    completed Tool Enumeration run on the same target and project. ``previous`` is ``None`` when there is
    nothing to compare with, and for a run that did not complete (``incomplete`` holds its status, since a
    partial inventory would show every missing tool as removed). This is the domain logic behind the
    ``/runs/{id}/tool_enumeration/drift`` endpoint and the project report's per-run drift."""
    current = inventory_of(run.summary)
    if run.status != "completed":
        return {"previous": None, "current_tools": len(current), "incomplete": run.status}
    if not _answered(run):
        return {"previous": None, "current_tools": 0, "incomplete": "missing usable replies"}
    q = (
        select(Run, Target.name)
        .outerjoin(Target, Target.id == Run.target_id)
        .where(
            Run.module == MODULE_ID,
            func.json_extract(Run.params, "$.replay_of").is_(None),  # one probe sent again
            Run.id != run.id,
            Run.status == "completed",
            Run.target_id == run.target_id,
            Run.created_at < run.created_at,
        )
    )
    # Same project (both unscoped counts as the same context).
    q = q.where(Run.project_id.is_(None) if run.project_id is None else Run.project_id == run.project_id)
    earlier = await s.execute(q.order_by(Run.created_at.desc()))
    prev = next((row for row in earlier if _answered(row[0])), None)
    if prev is None:
        return {"previous": None, "current_tools": len(current)}
    previous_run, prev_target_name = prev
    # A tool counts as removed only when every probe that ran before ran again.
    repeated = probes_of(previous_run.summary) <= probes_of(run.summary)
    diff = tool_drift(current, inventory_of(previous_run.summary), repeated=repeated)
    return {
        "previous": {
            "run_id": previous_run.id,
            "project_id": previous_run.project_id,
            "run_name": previous_run.name or previous_run.id,
            "target_name": prev_target_name or (previous_run.target_snapshot or {}).get("name"),
            "created_at": previous_run.created_at,
            "tools": len(inventory_of(previous_run.summary)),
        },
        "added": [_drift_row(r) for r in diff["added"]],
        "removed": [_drift_row(r) for r in diff["removed"]],
        "unseen": [_drift_row(r) for r in diff["unseen"]],
        "changed": diff["changed"],
        "unchanged": len(diff["unchanged"]),
        "finding": drift_suggestion(diff),
    }


async def add_drift_to_report(s: AsyncSession, runs: list[dict[str, Any]]) -> None:
    """Give each completed Tool Enumeration run of a report its drift: a ``tool_drift`` table (one row per
    added, removed or changed tool) and a one-line comparison in its warnings. Changes ``runs`` in place;
    the stored summaries are untouched."""
    for rd in runs:
        if rd.get("module") != MODULE_ID or rd.get("status") != "completed":
            continue
        run = await s.get(Run, rd["id"])
        drift = await drift_of(s, run) if run is not None else {}
        prev = drift.get("previous")
        if not prev:
            continue
        rows = [
            {"change": kind, "tool": r["tool"], "detail": ", ".join(r["params"]) or "no params"}
            for kind in ("added", "removed")
            for r in drift[kind]
        ] + [
            {"change": "changed", "tool": c["tool"], "detail": "; ".join(c["changes"])}
            for c in drift["changed"]
        ]
        summary = rd["summary"] = dict(rd.get("summary") or {})
        line = f"Tool drift since “{prev['run_name']}” ({str(prev['created_at'])[:10]}): " + (
            f"{len(drift['added'])} added, {len(drift['removed'])} removed, {len(drift['changed'])} changed."
            if rows
            else f"no change ({drift['unchanged']} tools as before)."
        )
        if unseen := drift["unseen"]:
            line += (
                f" Not seen again: {name_list(r['tool'] for r in unseen)}. This run did not repeat every probe "
                "of that one, so nothing says they are gone."
            )
        summary["warnings"] = [*(summary.get("warnings") or []), line]
        if rows:
            summary["tables"] = {**(summary.get("tables") or {}), "tool_drift": rows}
