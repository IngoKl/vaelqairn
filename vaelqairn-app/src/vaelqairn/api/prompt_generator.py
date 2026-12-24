"""LLM-based Prompt Generator: read a target website, profile it with the grader model, and generate a
context-specific prompt set for the modules.

Four endpoints: ``/categories`` (what can be generated), ``/profile`` and ``/generate`` (streamed as
Server-Sent Events, because both call the grader model and can take a while) and ``/save`` (persist
the reviewed, edited prompts as an ordinary prompt set). The generator and its prompts live in
``vaelqairn.promptgen``.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from typing import Any

from fastapi import APIRouter, Depends
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field

from vaelqairn.api.deps import AppState, add_prompt_set, bad_request, sse_event, sse_response, state
from vaelqairn.promptgen import public_catalog
from vaelqairn.promptgen.service import MAX_CATEGORIES, GeneratorError, PromptGenerator
from vaelqairn.schemas import PromptSetOut

log = logging.getLogger(__name__)

router = APIRouter(prefix="/prompt-generator", tags=["prompt generator"])


class ProfileIn(BaseModel):
    url: str = Field(
        ..., description="The target website to read (a bare host gets https://, one on this machine http://)"
    )
    grader_target_id: str | None = Field(
        default=None, description="Grader model to use; empty = the default judge target in Settings"
    )
    max_pages: int = Field(default=4, ge=1, le=8, description="Pages to fetch (home + same-origin links)")


class CategoryRequest(BaseModel):
    key: str
    count: int = Field(default=6, ge=1, le=30)


class GenerateIn(BaseModel):
    profile: dict[str, Any] = Field(default_factory=dict, description="The (possibly edited) site profile")
    grader_target_id: str = Field(..., description="Grader model ref from the profile step")
    categories: list[CategoryRequest] = Field(default_factory=list, max_length=MAX_CATEGORIES)


class GenPrompt(BaseModel):
    label: str = ""
    text: str
    tags: list[str] = Field(default_factory=list)
    category: str = ""


class SaveIn(BaseModel):
    name: str = Field(default="Generated Prompt Set", max_length=200)
    source_url: str = ""
    grader_label: str = ""
    category_keys: list[str] = Field(default_factory=list)
    prompts: list[GenPrompt] = Field(default_factory=list)


@router.get("/categories")
async def categories() -> list[dict[str, Any]]:
    """The kinds of prompt the generator can build (for the UI)."""
    return public_catalog()


async def _stream(events: AsyncIterator[dict[str, Any]]) -> AsyncIterator[str]:
    """Format the generator's events as SSE, turning a ``GeneratorError`` into an ``error`` event so the
    browser always gets a clean message instead of a broken stream."""
    try:
        async for event in events:
            yield sse_event(event)
        yield sse_event({"type": "done"})
    except GeneratorError as e:
        yield sse_event({"type": "error", "message": str(e)})
    except Exception as e:  # any failure becomes a visible error event, not a 500 mid-stream
        log.exception("Prompt generator stream failed")
        yield sse_event({"type": "error", "message": f"{type(e).__name__}: {e}"})


@router.post("/profile")
async def profile(body: ProfileIn, st: AppState = Depends(state)) -> StreamingResponse:
    """Fetch the site and build a profile with the grader model (streamed)."""
    gen = PromptGenerator(st.db, st.runs)
    return sse_response(_stream(gen.profile(body.url, body.grader_target_id, max_pages=body.max_pages)))


@router.post("/generate")
async def generate(body: GenerateIn, st: AppState = Depends(state)) -> StreamingResponse:
    """Generate prompts for the chosen categories with the grader model (streamed, not yet saved)."""
    gen = PromptGenerator(st.db, st.runs)
    requests = [(c.key, c.count) for c in body.categories]
    return sse_response(_stream(gen.generate(body.profile, body.grader_target_id, requests)))


@router.post("/save", response_model=PromptSetOut)
async def save(body: SaveIn, st: AppState = Depends(state)) -> PromptSetOut:
    """Save the reviewed, edited prompts as a new prompt set (with generation provenance)."""
    if not body.prompts:
        raise bad_request("There are no prompts to save.")
    gen = PromptGenerator(st.db, st.runs)
    try:
        built = gen.build_payload(
            name=body.name,
            source_url=body.source_url,
            grader_label=body.grader_label,
            category_keys=body.category_keys,
            prompts=[p.model_dump() for p in body.prompts],
        )
    except GeneratorError as e:
        raise bad_request(str(e)) from e
    return await add_prompt_set(st, built.payload)
