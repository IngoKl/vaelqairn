from fastapi import APIRouter, Depends

from vaelqairn.api import (
    beacon,
    bypasses,
    canaries,
    chat,
    compare,
    curl_import,
    documents,
    findings,
    fingerprint,
    injection_kits,
    knowledge,
    meta,
    notes,
    packs,
    projects,
    prompt_generator,
    prompt_sets,
    results,
    runs,
    search,
    settings,
    targets,
    tool_enumeration,
)
from vaelqairn.api.deps import well_formed_text

# Every endpoint refuses a JSON body with a lone UTF-16 surrogate (it could be stored but never read).
api_router = APIRouter(dependencies=[Depends(well_formed_text)])
for _r in (
    meta.router,
    curl_import.router,  # before targets: its fixed /targets/... paths must not meet /{target_id}
    targets.router,
    prompt_sets.router,
    prompt_generator.router,
    runs.router,
    results.router,
    compare.router,
    chat.router,
    documents.router,
    fingerprint.router,
    tool_enumeration.router,
    projects.router,
    canaries.router,
    knowledge.router,
    injection_kits.router,
    search.router,
    findings.router,
    notes.router,
    packs.router,
    bypasses.router,
    settings.router,
    beacon.router,
):
    api_router.include_router(_r)
