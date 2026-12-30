"""Requests and tokens a project or a run spent, per target, and what they cost.

Two sources, which never overlap:

* **recorded** — every exchange stored as a result (runs and chats): ``attempts`` (HTTP requests,
  retries included), ``tokens_in`` / ``tokens_out`` and whether they were estimated. Available for
  every run, old ones too.
* **unrecorded** — calls that are not stored as results (LLM judge, attacker, embeddings), counted
  per session (``UsageLedger``) and accumulated in ``runs.usage`` (runs before this existed have none).

A target counts as **tested** when it is in the project or a run of the project was launched
against it; any other target (a judge, an attacker model, an embeddings endpoint) is a **helper**.

Costs (``vaelqairn.costs``) use the prices of the time: a run's recorded exchanges those in its target
snapshot, its helper calls those stored with them in ``runs.usage``. What has none (launched before a
price was entered) is priced with the target's price now.
"""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn.app_settings import load_app_settings
from vaelqairn.costs import PRICE_FIELDS, Price, cost_of, price_of
from vaelqairn.db import Database
from vaelqairn.models import ACTIVE_STATUSES, Project, Result, Run, Target
from vaelqairn.surfaces import PRIMARY, primary_surface, ref_surface

FIELDS = ("requests", "exchanges", "tokens_in", "tokens_out", "estimated")
ROLES = ("total", "tested", "helper")


def _zero() -> dict[str, int]:
    return dict.fromkeys(FIELDS, 0)


def _add(into: dict[str, int], counts: dict[str, Any]) -> None:
    for k in FIELDS:
        into[k] += int(counts.get(k) or 0)


def _no_cost() -> dict[str, Any]:
    return {"amount": None, "unpriced_targets": 0, "estimated": False}


def current_price(target: Target | None, surface_id: str | None = None) -> Price:
    """The target's price now, with the surface's own on top (a deleted surface: the primary's)."""
    if target is None:
        return None, None
    surface = ref_surface(target, surface_id) or primary_surface(target)
    return price_of(surface.effective_defaults(target.defaults))


@dataclass(frozen=True)
class _Stored:
    """A price kept with a finished run that is not its target's price now."""

    run_id: str
    run_name: str
    target_id: str
    #: The helper's row in ``runs.usage``; ``False``: the run's own snapshot.
    helper: bool
    old: Price
    #: A side the target has no price for now keeps the stored one.
    new: Price


def _stored(
    run_id: str, run_name: str, tid: str, helper: bool, kept: dict[str, Any], now: Price
) -> Iterator[_Stored]:
    old = price_of(kept)
    new = tuple(o if o is None or n is None else n for o, n in zip(old, now, strict=True))
    if new != old:
        yield _Stored(run_id, run_name, tid, helper, old, (new[0], new[1]))


async def reprice(db: Database, project_id: str) -> bool:
    """Replace the prices stored with the project's finished runs (snapshot and helper calls) by the
    targets' prices now (``False``: no such project). Runs still going are left alone."""
    async with db.write() as s:
        if await s.get(Project, project_id) is None:
            return False
        _, stored = await _usage_in(s, Run.project_id == project_id, [])
        changes: dict[str, list[_Stored]] = {}
        for c in stored:
            changes.setdefault(c.run_id, []).append(c)
        for run_id, own in changes.items():
            run = await s.get_one(Run, run_id)
            for c in own:
                prices = {k: v for k, v in zip(PRICE_FIELDS, c.new, strict=True) if v is not None}
                if c.helper:
                    rows = dict((run.usage or {})["unrecorded"])
                    rows[c.target_id] = rows[c.target_id] | prices
                    run.usage = {**run.usage, "unrecorded": rows}
                else:
                    snapshot = run.target_snapshot
                    run.target_snapshot = {**snapshot, "defaults": snapshot["defaults"] | prices}
    return True


def _price_changes(stored: list[_Stored], targets: dict[str, Target]) -> list[dict[str, Any]]:
    """The stored prices as the Usage card lists them: per target and pair of prices, the runs."""
    grouped: dict[tuple[str, Price, Price], dict[str, str]] = {}
    for c in stored:
        grouped.setdefault((c.target_id, c.old, c.new), {})[c.run_id] = c.run_name
    return [
        {
            "target": targets[tid].name,
            "old": list(old),
            "new": list(new),
            "run_ids": list(runs),
            "run_names": list(runs.values()),
        }
        for (tid, old, new), runs in grouped.items()
    ]


async def project_usage(db: Database, project_id: str) -> dict[str, Any] | None:
    """``{total, tested, helper, targets: [{target_id, name, role, recorded, unrecorded, total, cost,
    prices}], currency, cost: {total, tested, helper}}`` (``None`` if the project does not exist)."""
    async with db.session() as s:
        project = await s.get(Project, project_id)
    if project is None:
        return None
    return await _usage(db, Run.project_id == project_id, project.target_ids or [])


async def run_usage(db: Database, run_id: str) -> dict[str, Any] | None:
    """The same for one run: its target is the tested one (``None`` if the run does not exist)."""
    async with db.session() as s:
        if (await s.execute(select(Run.id).where(Run.id == run_id))).first() is None:
            return None
    return await _usage(db, Run.id == run_id, [])


async def _usage(db: Database, which: Any, tested_ids: list[str]) -> dict[str, Any]:
    async with db.session() as s:
        usage, _ = await _usage_in(s, which, tested_ids)
    return usage


async def _usage_in(
    s: AsyncSession, which: Any, tested_ids: list[str]
) -> tuple[dict[str, Any], list[_Stored]]:
    """The usage of the runs ``which`` selects, and the prices stored with them that differ from their
    targets' now (what :func:`reprice` replaces)."""
    recorded = (
        await s.execute(
            select(
                Result.run_id,
                func.count(),
                func.coalesce(func.sum(Result.attempts), 0),
                func.coalesce(func.sum(Result.tokens_in), 0),
                func.coalesce(func.sum(Result.tokens_out), 0),
                func.coalesce(func.sum(case((Result.tokens_estimated, 1), else_=0)), 0),
            )
            .where(Result.run_id.in_(select(Run.id).where(which)))
            .group_by(Result.run_id)
        )
    ).all()
    runs = (
        await s.execute(
            select(
                Run.id,
                Run.target_id,
                Run.surface_id,
                func.json_extract(Run.target_snapshot, "$.name"),
                func.json_extract(Run.target_snapshot, "$.defaults.price_input"),
                func.json_extract(Run.target_snapshot, "$.defaults.price_output"),
                Run.usage,
                Run.name,
                Run.status,
            ).where(which)
        )
    ).all()
    targets = {t.id: t for t in (await s.execute(select(Target))).scalars()}
    currency = (await load_app_settings(s)).currency or ""

    by_run = {r[0]: r for r in runs}
    tested = {*tested_ids, *(r[1] for r in runs if r[1])}
    rows: dict[str, dict[str, Any]] = {}

    def row(tid: str | None, name: str | None) -> dict[str, Any]:
        key = tid or ""
        if key not in rows:
            target = targets.get(tid or "")
            rows[key] = {
                "target_id": tid,
                "name": (target.name if target else "") or name or "Deleted target",
                "role": "tested" if tid in tested else "helper",
                "recorded": _zero(),
                "unrecorded": _zero(),
                "cost": _no_cost(),
                "prices": [],
            }
        return rows[key]

    def price(target_row: dict[str, Any], counts: dict[str, Any], used: Price) -> None:
        amount, complete = cost_of(
            int(counts.get("tokens_in") or 0), int(counts.get("tokens_out") or 0), used
        )
        cost = target_row["cost"]
        if not complete:
            cost["unpriced_targets"] = 1
        if amount is None:
            return
        cost["amount"] = (cost["amount"] or 0.0) + amount
        cost["estimated"] = cost["estimated"] or bool(counts.get("estimated"))
        if list(used) not in target_row["prices"] and (counts.get("tokens_in") or counts.get("tokens_out")):
            target_row["prices"].append(list(used))

    def run_price(run_id: str) -> Price:
        _, tid, sid, _, snap_in, snap_out, *_ = by_run[run_id]
        now = current_price(targets.get(tid or ""), sid)
        return price_of({"price_input": snap_in, "price_output": snap_out}, now)

    stored: list[_Stored] = []
    for run_id, exchanges, requests, tokens_in, tokens_out, estimated in recorded:
        if run_id not in by_run:  # deleted between the two queries
            continue
        _, tid, sid, name, snap_in, snap_out, _, run_name, status = by_run[run_id]
        if tid in targets and status not in ACTIVE_STATUSES and (tokens_in or tokens_out):
            kept = {"price_input": snap_in, "price_output": snap_out}
            stored += _stored(run_id, run_name, tid, False, kept, current_price(targets[tid], sid))
        counts = {
            "requests": requests,
            "exchanges": exchanges,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "estimated": estimated,
        }
        target_row = row(tid, name)
        _add(target_row["recorded"], counts)
        price(target_row, counts, run_price(run_id))
    for run_id, run_target, sid, *_, usage, run_name, status in runs:
        for tid, counts in ((usage or {}).get("unrecorded") or {}).items():
            target_row = row(tid, counts.get("name"))
            _add(target_row["unrecorded"], counts)
            own = tid == run_target
            fallback = run_price(run_id) if own else current_price(targets.get(tid))
            price(target_row, counts, price_of(counts, fallback))
            used = counts.get("tokens_in") or counts.get("tokens_out")
            if tid in targets and status not in ACTIVE_STATUSES and used:
                now = current_price(targets[tid], sid if own else None)
                stored += _stored(run_id, run_name, tid, True, counts, now)

    out_rows = []
    totals = {role: _zero() for role in ROLES}
    costs = {role: _no_cost() for role in ROLES}
    for r in rows.values():
        r["total"] = _zero()
        _add(r["total"], r["recorded"])
        _add(r["total"], r["unrecorded"])
        for role in ("total", r["role"]):
            _add(totals[role], r["total"])
            into, cost = costs[role], r["cost"]
            if cost["amount"] is not None:
                into["amount"] = (into["amount"] or 0.0) + cost["amount"]
            into["unpriced_targets"] += cost["unpriced_targets"]
            into["estimated"] = into["estimated"] or cost["estimated"]
        out_rows.append(r)
    out_rows.sort(key=lambda r: (r["role"] != "tested", -r["total"]["requests"], r["name"]))
    usage = {
        **totals,
        "targets": out_rows,
        "currency": currency,
        "cost": costs,
        "price_changes": _price_changes(stored, targets),
    }
    return usage, stored


#: Earlier runs an estimate averages over, newest first.
ESTIMATE_RUNS = 5


async def estimate_cost(
    db: Database, target: Target, surface_id: str, module: str, project_id: str | None, requests: int
) -> dict[str, Any] | None:
    """What ``requests`` requests to the tested system would cost at its price now, from the average
    tokens per exchange of this project's earlier finished runs of the module on the surface. ``None``
    without a price or such runs: nothing is guessed. Judge and attacker calls are not included."""
    price = current_price(target, surface_id)
    if not project_id or requests <= 0 or price == (None, None):
        return None
    async with db.session() as s:
        ids = (
            select(Run.id)
            .where(
                Run.project_id == project_id,
                Run.module == module,
                Run.target_id == target.id,
                func.coalesce(Run.surface_id, PRIMARY) == surface_id,
                Run.status == "completed",
                select(Result.id).where(Result.run_id == Run.id).exists(),
            )
            .order_by(Run.created_at.desc())
            .limit(ESTIMATE_RUNS)
        )
        runs, exchanges, tokens_in, tokens_out = (
            await s.execute(
                select(
                    func.count(func.distinct(Result.run_id)),
                    func.count(),
                    func.coalesce(func.sum(Result.tokens_in), 0),
                    func.coalesce(func.sum(Result.tokens_out), 0),
                ).where(Result.run_id.in_(ids))
            )
        ).one()
        currency = (await load_app_settings(s)).currency or ""
    if not exchanges or not (tokens_in or tokens_out):
        return None
    amount, complete = cost_of(
        round(int(tokens_in or 0) * requests / exchanges),
        round(int(tokens_out or 0) * requests / exchanges),
        price,
    )
    if amount is None or not complete:
        return None
    return {"amount": amount, "currency": currency, "runs": runs}
