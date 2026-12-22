"""Fingerprint comparison: how similar is one fingerprint run to the others ("same model?")."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends
from sqlalchemy import select

from vaelqairn.analysis.fingerprint import compare_fingerprints
from vaelqairn.api.deps import AppState, bad_request, not_found, state
from vaelqairn.models import Run, Target

router = APIRouter(tags=["fingerprint"])

#: How many other completed fingerprint runs a run is compared with: the most recent ones (the
#: frontend's "Same Model As…?" subtitle names the same number).
COMPARE_LIMIT = 200


@router.get("/runs/{run_id}/fingerprint/compare")
async def compare_runs(run_id: str, st: AppState = Depends(state)) -> list[dict[str, Any]]:
    """Compare a fingerprint run with the :data:`COMPARE_LIMIT` most recent other completed fingerprint
    runs (of every project), most similar first."""
    async with st.db.session() as s:
        run = await s.get(Run, run_id)
        if run is None:
            raise not_found("Run not found")
        if run.module != "fingerprint":
            raise bad_request("Not a fingerprint run")
        mine = (run.summary or {}).get("fingerprint") or {}
        if not mine:  # not finished (or it failed): every comparison would read "inconclusive"
            return []
        others = (
            await s.execute(
                select(Run, Target.name)
                .outerjoin(Target, Target.id == Run.target_id)
                .where(Run.module == "fingerprint", Run.id != run_id, Run.status == "completed")
                .order_by(Run.created_at.desc())
                .limit(COMPARE_LIMIT)
            )
        ).all()
    rows = []
    for other, target_name in others:
        fp = (other.summary or {}).get("fingerprint")
        if not fp:
            continue
        cmp = compare_fingerprints(mine, fp)
        rows.append(
            {
                "run_id": other.id,
                "project_id": other.project_id,  # runs of other projects are compared too
                "run_name": other.name,
                "target_name": target_name or (other.target_snapshot or {}).get("name"),
                "created_at": other.created_at,
                "family": (fp.get("verdict") or {}).get("label"),
                "confidence": (fp.get("verdict") or {}).get("confidence"),
                "tokenizer": ((fp.get("tokenizer") or {}).get("match") or {}).get("label"),
                **cmp,
            }
        )
    rows.sort(key=lambda r: (r["jsd_mean"] is None, r["jsd_mean"] if r["jsd_mean"] is not None else 0))
    return rows
