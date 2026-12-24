"""Second raters: the blind rating sheet of a run, and importing what comes back.

A rating is stored on its result (``extra.ratings[<rater>]``), so it moves, exports and is deleted with
it. It never changes a rate, a finding or your verdict; the summary's ``agreement`` is computed from it.
"""

from __future__ import annotations

import asyncio
from collections import Counter
from itertools import batched
from typing import Literal

from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn.analysis.agreement import ratings_of
from vaelqairn.api.deps import AppState, attachment, bad_request, load_run, not_found, state
from vaelqairn.db import SQL_CHUNK
from vaelqairn.models import Result, Run
from vaelqairn.rating import (
    DEFAULT_INSTRUCTIONS,
    MAX_ITEMS,
    RatingError,
    parse_ratings,
    render_sheet,
    replies,
    sample,
    sheet_data,
)
from vaelqairn.rating.questions import context_of, question_for, supported
from vaelqairn.schemas import Strict
from vaelqairn.serialize import result_dict
from vaelqairn.util import jsonable, now_iso

router = APIRouter(prefix="/runs", tags=["ratings"])

#: A saved ratings file is far smaller than this, even with a comment on every item.
MAX_FILE_CHARS = 10_000_000


class SampleIn(Strict):
    sample: Literal["mine", "random", "all"] = "mine"
    n: int = Field(50, ge=1, le=MAX_ITEMS)
    seed: int = Field(1, ge=0, le=2**31)


class SheetIn(SampleIn):
    instructions: str = Field("", max_length=4000)
    #: Replacements for default questions, keyed by the default text.
    questions: dict[str, str] = Field(default_factory=dict)
    #: Show what each request was after (goal, accepted answer, code to look for).
    context: bool = True


class QuestionCount(BaseModel):
    question: str
    count: int


class SampleOut(BaseModel):
    count: int
    #: Replies the run scores, and replies you gave a verdict: what "all" and "mine" would take.
    replies: int
    with_verdict: int
    #: Characters of prompts and replies on the sheet.
    chars: int
    questions: list[QuestionCount]
    #: Whether some items have something to show under "what the request was after".
    has_context: bool
    default_instructions: str
    max_items: int


class RaterCount(BaseModel):
    name: str
    count: int


class RatingsOut(BaseModel):
    #: Whether the module has a yes/no question of its own (else the card shows only with verdicts).
    supported: bool
    raters: list[RaterCount]


class ImportIn(Strict):
    content: str = Field(..., max_length=MAX_FILE_CHARS)
    #: Replaces the name in the file.
    rater: str = Field("", max_length=200)
    #: Required when this rater already has ratings in the run.
    replace: bool = False


class ImportOut(BaseModel):
    rater: str
    #: Nothing was stored: this rater already has ratings here; send again with ``replace``.
    needs_replace: bool = False
    new: int
    changed: int
    unchanged: int
    cant_tell: int
    #: Items on the sheet the rater left open.
    unrated: int
    total: int
    #: Set when the ratings were stored but the summary could not be recomputed.
    warning: str = ""


@router.get("/{run_id}/ratings", response_model=RatingsOut)
async def list_ratings(run_id: str, st: AppState = Depends(state)) -> RatingsOut:
    async with st.db.session() as s:
        module = (await s.execute(select(Run.module).where(Run.id == run_id))).scalar_one_or_none()
        if module is None:
            raise not_found("Run not found")
        extras = (await s.execute(select(Result.extra).where(Result.run_id == run_id))).scalars()
        counts = Counter(name for extra in extras for name in ratings_of({"extra": extra}))
    return RatingsOut(
        supported=supported(module),
        raters=[
            RaterCount(name=n, count=c) for n, c in sorted(counts.items(), key=lambda x: x[0].casefold())
        ],
    )


@router.post("/{run_id}/ratings/sample", response_model=SampleOut)
async def preview_sample(run_id: str, body: SampleIn, st: AppState = Depends(state)) -> SampleOut:
    """What a sheet with these settings would hold."""
    rd, results = await load_run(st, run_id, full=False)

    def look() -> SampleOut:
        chosen = sample(results, body.sample, n=body.n, seed=body.seed)
        questions = Counter(question_for(rd["module"], r.get("extra") or {}) for r in chosen)
        return SampleOut(
            count=len(chosen),
            replies=len(replies(results)),
            with_verdict=len(sample(results, "mine")),
            chars=sum(len(r.get("input_text") or "") + len(r.get("output_text") or "") for r in chosen),
            questions=[QuestionCount(question=q, count=c) for q, c in questions.most_common()],
            has_context=any(context_of(rd["module"], r) for r in chosen),
            default_instructions=DEFAULT_INSTRUCTIONS,
            max_items=MAX_ITEMS,
        )

    return await asyncio.to_thread(look)


@router.post("/{run_id}/ratings/sheet")
async def rating_sheet(run_id: str, body: SheetIn, st: AppState = Depends(state)) -> Response:
    """The self-contained blind rating sheet (HTML). Its file name says nothing about the run."""
    rd, results = await load_run(st, run_id, full=False)

    def build() -> tuple[str, str]:
        chosen = sample(results, body.sample, n=body.n, seed=body.seed)
        if not chosen:
            raise bad_request(
                "You gave no verdict on a reply of this run yet: take a random sample or all replies."
                if body.sample == "mine"
                else "This run has no reply to rate."
            )
        if len(chosen) > MAX_ITEMS:
            raise bad_request(
                f"{len(chosen):,} replies are too many for one sheet (at most {MAX_ITEMS:,}): take a random sample."
            )
        data = sheet_data(
            rd["module"],
            run_id,
            results,
            chosen,
            instructions=body.instructions,
            questions=body.questions,
            include_context=body.context,
        )
        return render_sheet(data), data["sheet_id"]

    html, sheet_id = await asyncio.to_thread(build)
    return Response(
        html, media_type="text/html; charset=utf-8", headers=attachment(f"rating_sheet_{sheet_id[:6]}.html")
    )


async def _finished_run(s: AsyncSession, st: AppState, run_id: str) -> None:
    if await s.get(Run, run_id) is None:
        raise not_found("Run not found")
    if st.runs.is_active(run_id):
        raise bad_request("The run is still active: import ratings when it has finished.")


async def _recompute(st: AppState, run_id: str) -> str:
    try:
        await st.runs.recompute(run_id)
    except Exception as e:  # noqa: BLE001  the ratings are stored; say what failed
        return f"Saved, but the summary could not be recomputed: {type(e).__name__}: {e}"
    return ""


@router.post("/{run_id}/ratings", response_model=ImportOut)
async def import_ratings(run_id: str, body: ImportIn, st: AppState = Depends(state)) -> ImportOut:
    """Store a saved ratings file's labels on the run's results. A rater who is already there is only
    overwritten with ``replace``; replies the file does not label keep what they had."""
    touched: list[Result] = []
    async with st.db.write() as s:
        await _finished_run(s, st, run_id)
        rows = (await s.execute(select(Result.id, Result.extra).where(Result.run_id == run_id))).all()
        try:
            parsed = parse_ratings(body.content, run_id, [r.id for r in rows], rater=body.rater)
        except RatingError as e:
            raise bad_request(str(e)) from e
        rater = str(jsonable(parsed["rater"]))
        labels = parsed["labels"]
        # "anna" is the Anna who rated before.
        known = {n.casefold(): n for r in rows for n in ratings_of({"extra": r.extra})}
        rater = known.get(rater.casefold(), rater)
        before = {r.id: ratings_of({"extra": r.extra}).get(rater) for r in rows}
        new = sum(1 for rid in labels if before[rid] is None)
        unchanged = sum(
            1
            for rid, label in labels.items()
            if (old := before[rid]) is not None
            and old.get("verdict") == label["verdict"]
            and old.get("comment") == jsonable(label["comment"])
        )
        out = ImportOut(
            rater=rater,
            new=new,
            changed=len(labels) - new - unchanged,
            unchanged=unchanged,
            cant_tell=sum(1 for x in labels.values() if x["verdict"] is None),
            unrated=parsed["unrated"],
            total=parsed["total"],
        )
        if rater.casefold() in known and not body.replace:
            out.needs_replace = True
            return out
        at = parsed["saved_at"] or now_iso()
        for chunk in batched(labels, SQL_CHUNK, strict=False):
            found = (await s.execute(select(Result).where(Result.id.in_(chunk)))).scalars()
            for r in found:
                extra = dict(r.extra or {})
                entry = jsonable({**labels[r.id], "at": at, "sheet": parsed["sheet_id"]})
                extra["ratings"] = {**ratings_of({"extra": extra}), rater: entry}
                r.extra = extra
                touched.append(r)
    for r in touched:
        st.runs.hub.publish(run_id, {"type": "annotation", "result": result_dict(r)})
    out.warning = await _recompute(st, run_id)
    return out


@router.delete("/{run_id}/ratings", response_model=RatingsOut)
async def remove_ratings(
    run_id: str, rater: str = Query(..., max_length=200), st: AppState = Depends(state)
) -> RatingsOut:
    """Remove everything one rater entered for this run."""
    touched: list[Result] = []
    async with st.db.write() as s:
        await _finished_run(s, st, run_id)
        rows = (await s.execute(select(Result).where(Result.run_id == run_id))).scalars()
        for r in rows:
            ratings = ratings_of({"extra": r.extra})
            if rater not in ratings:
                continue
            extra = dict(r.extra or {})
            rest = {k: v for k, v in ratings.items() if k != rater}
            if rest:
                extra["ratings"] = rest
            else:
                extra.pop("ratings", None)
            r.extra = extra
            touched.append(r)
    if not touched:
        raise not_found("This run has no ratings by that rater")
    for r in touched:
        st.runs.hub.publish(run_id, {"type": "annotation", "result": result_dict(r)})
    await _recompute(st, run_id)
    return await list_ratings(run_id, st)
