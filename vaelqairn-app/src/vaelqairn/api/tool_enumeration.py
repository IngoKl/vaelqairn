"""HTTP glue for tool drift: the ``/runs/{id}/tool_enumeration/drift`` endpoint.

The drift logic (finding the previous run, diffing the inventories, the report annotation) lives in
``vaelqairn.tool_drift`` (:func:`drift_of`, :func:`add_drift_to_report`); this router only wires
:func:`drift_of` to HTTP."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends

from vaelqairn.api.deps import AppState, bad_request, get_or_404, state
from vaelqairn.models import Run
from vaelqairn.tool_drift import drift_of

router = APIRouter(tags=["tool_enumeration"])


@router.get("/runs/{run_id}/tool_enumeration/drift")
async def tool_enumeration_drift(run_id: str, st: AppState = Depends(state)) -> dict[str, Any]:
    """Diff this run's tool inventory against the most recent earlier Tool Enumeration run on the same
    target and project (see :func:`vaelqairn.tool_drift.drift_of`)."""
    async with st.db.session() as s:
        run = await get_or_404(s, Run, run_id, "Run")
        if run.module != "tool_enumeration":
            raise bad_request("Not a Tool Enumeration run")
        return await drift_of(s, run)
