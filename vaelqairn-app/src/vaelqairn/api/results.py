"""Single results and annotations."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Path

from vaelqairn.api.deps import AppState, not_found, state
from vaelqairn.models import Result
from vaelqairn.schemas import SQLITE_INT_MAX, ResultOut, ResultPatch
from vaelqairn.serialize import result_dict

router = APIRouter(prefix="/results", tags=["results"])
ResultId = Path(..., ge=-SQLITE_INT_MAX, le=SQLITE_INT_MAX)


@router.get("/{result_id}", response_model=ResultOut)
async def get_result(result_id: int = ResultId, st: AppState = Depends(state)) -> ResultOut:
    async with st.db.session() as s:
        r = await s.get(Result, result_id)
    if r is None:
        raise not_found("Result not found")
    return ResultOut(**result_dict(r, full=True))


@router.patch("/{result_id}", response_model=ResultOut)
async def annotate(body: ResultPatch, result_id: int = ResultId, st: AppState = Depends(state)) -> ResultOut:
    async with st.db.write() as s:
        r = await s.get(Result, result_id)
        if r is None:
            raise not_found("Result not found")
        data = body.model_dump(exclude_unset=True)
        if "annotation_label" in data:
            r.annotation_label = (data["annotation_label"] or "").strip() or None
        if "annotation_note" in data:
            r.annotation_note = data["annotation_note"] or None
        if "flagged" in data and data["flagged"] is not None:
            r.flagged = bool(data["flagged"])
    st.runs.hub.publish(r.run_id, {"type": "annotation", "result": result_dict(r)})
    return ResultOut(**result_dict(r, full=True))
