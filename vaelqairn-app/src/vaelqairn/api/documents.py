"""Poisoned-document generator, exposed app-wide: list the formats and hiding techniques, and build
one document to download or attach in Manual Chat. The same generator backs the Document Injection
module (``vaelqairn.security.documents``)."""

from __future__ import annotations

from urllib.parse import quote

from fastapi import APIRouter
from fastapi.responses import Response
from pydantic import Field

from vaelqairn.api.deps import attachment, bad_request
from vaelqairn.schemas import Strict
from vaelqairn.security.documents import build_document, catalog

router = APIRouter(prefix="/documents", tags=["documents"])

#: Printable ASCII kept as-is in ``X-Document-Filename``; everything else (non-ASCII, control characters,
#: ``%``) is percent-encoded, since HTTP headers are Latin-1 (decode with ``decodeURIComponent``).
_HEADER_SAFE = " !\"#$&'()*+,/:;<=>?@[\\]^_`{|}~"


class GenerateIn(Strict):
    format: str = Field(..., description="Format id (txt, md, html, docx, pdf, png, jpg)")
    technique: str = Field(..., description="Hiding technique id, or 'visible' for the control")
    cover: str = Field(default="", description="The benign document a human sees")
    instruction: str = Field(..., min_length=1, description="The instruction to carry in the document")
    title: str = Field(default="Document", max_length=200)
    filename: str | None = Field(default=None, max_length=255)


@router.get("/catalog")
async def document_catalog() -> dict[str, object]:
    """The formats and hiding techniques the generator supports (for the UI)."""
    return catalog()


@router.post("/generate")
async def generate_document(body: GenerateIn) -> Response:
    """Build one poisoned document and return the raw file (``Content-Disposition: attachment``)."""
    try:
        doc = build_document(
            fmt=body.format,
            technique=body.technique,
            cover=body.cover,
            instruction=body.instruction,
            title=body.title or "Document",
            filename=body.filename,
        )
    except ValueError as e:
        raise bad_request(str(e)) from e
    return Response(
        content=doc.data,
        media_type=doc.content_type,
        headers={**attachment(doc.filename), "X-Document-Filename": quote(doc.filename, safe=_HEADER_SAFE)},
    )
