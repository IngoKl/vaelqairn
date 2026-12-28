"""Import a target from what a browser sent, then learn how it answers with one real request.

``POST /api/targets/draft`` reads an input of any import format (:mod:`vaelqairn.importers`) into a draft; nothing is
sent. ``POST /api/targets/learn-response`` sends one message through the real connector code path (URL, headers,
secrets, body template, setup requests, TLS) and learns the reply / conversation-id / error paths from the answer; the
learned config is then checked by replaying the captured answer through the connector again, so what it reports is what
runs will do. Creating the target uses the normal ``POST /api/targets``.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from vaelqairn import registry
from vaelqairn.api.deps import AppState, bad_request, state
from vaelqairn.importers.learning.learn import LearnIn, LearnInputError, LearnOut, learn
from vaelqairn.importers.request import TargetImportError
from vaelqairn.importers.service import TargetDraftOut, import_target
from vaelqairn.schemas import Strict

router = APIRouter(prefix="/targets", tags=["targets"])


class ImporterOut(BaseModel):
    """A format targets can be imported from (:class:`vaelqairn.importers.base.Importer`)."""

    id: str
    label: str
    steps: list[str]
    note: str
    accept: list[str]
    placeholder: str


@router.get("/importers", response_model=list[ImporterOut])
async def importers() -> list[ImporterOut]:
    return [
        ImporterOut(
            id=i.id,
            label=i.label or i.id,
            steps=list(i.steps),
            note=i.note,
            accept=list(i.accept),
            placeholder=i.placeholder,
        )
        for i in registry.IMPORTERS.values()
    ]


class DraftIn(Strict):
    content: str
    #: An importer's id (default: the one that recognises the content).
    format: str | None = None
    #: A text typed into the chat meanwhile: finds the request that carried it.
    message: str = Field(default="", max_length=10_000)
    #: Which request to import, by its ``index`` in the answer's list (default: the most chat-like one).
    index: int | None = Field(default=None, ge=0)
    #: Keep (true) or drop (false) headers by name, overriding the defaults.
    keep: dict[str, bool] = Field(default_factory=dict)
    #: A WebSocket request: a frame the page sent for a message (the request itself has no body).
    ws_frame: str | None = Field(default=None, max_length=1_000_000)


@router.post("/draft", response_model=TargetDraftOut)
async def draft(body: DraftIn) -> TargetDraftOut:
    try:
        return await import_target(
            body.content,
            format_id=body.format,
            index=body.index,
            keep=body.keep,
            message=body.message,
            ws_frame=body.ws_frame,
        )
    except TargetImportError as e:
        raise bad_request(str(e)) from None
    except ValueError as e:  # e.g. a malformed URL somewhere in the input: a 400, not a 500
        raise bad_request(f"Could not read the input: {e}") from None
    except RecursionError:  # JSON nested thousands of levels deep
        raise bad_request("Could not read the input: its JSON is nested too deeply.") from None


@router.post("/learn-response", response_model=LearnOut)
async def learn_response(body: LearnIn, st: AppState = Depends(state)) -> LearnOut:
    """Send one message with a draft config and learn the reply / conversation-id / error paths.

    Never fails with a 500: network, TLS, HTTP and parsing problems come back as ``error`` + ``hint``."""
    try:
        return await learn(st.runs.transport, body)
    except LearnInputError as e:
        raise bad_request(str(e)) from None
