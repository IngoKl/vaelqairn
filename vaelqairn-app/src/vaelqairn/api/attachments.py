"""Files and hand-written evidence on findings (``vaelqairn.attachments``)."""

from __future__ import annotations

import asyncio
import hashlib
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import Field, model_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn.api.deps import AppState, attachment, bad_request, not_found, state
from vaelqairn.attachments import (
    IMAGE_TYPES,
    MAX_FILE_BYTES,
    MAX_FILES,
    MAX_FINDING_BYTES,
    MAX_PIXELS,
    clean_name,
    pixels,
    sniff,
    strip_metadata,
)
from vaelqairn.models import Attachment, Finding, Run
from vaelqairn.schemas import FindingOut, Strict
from vaelqairn.serialize import finding_dict
from vaelqairn.util import new_id, now_iso

router = APIRouter(prefix="/findings/{finding_id}", tags=["findings"])

MAX_CAPTION = 500
MAX_MANUAL_CHARS = 100_000
MAX_MANUAL_ENTRIES = 20


class AttachmentPatch(Strict):
    caption: str = Field(max_length=MAX_CAPTION)


class AttachmentOrder(Strict):
    ids: list[str] = Field(max_length=MAX_FILES)


class ManualEvidence(Strict):
    """Evidence the researcher got outside Vaelqairn, typed or pasted."""

    input: str = Field(default="", max_length=MAX_MANUAL_CHARS)
    output: str = Field(default="", max_length=MAX_MANUAL_CHARS)
    comment: str = Field(default="", max_length=MAX_MANUAL_CHARS)

    @model_validator(mode="after")
    def _something(self) -> ManualEvidence:
        if not (self.input.strip() or self.output.strip() or self.comment.strip()):
            raise ValueError("Give a request, a response or a comment")
        return self


async def _finding(s: AsyncSession, finding_id: str) -> Finding:
    f = await s.get(Finding, finding_id)
    if f is None:
        raise not_found("Finding not found")
    return f


def _attachment(f: Finding, attachment_id: str) -> Attachment:
    a = next((a for a in f.attachments if a.id == attachment_id), None)
    if a is None:
        raise not_found("Attachment not found")
    return a


async def _out(s: AsyncSession, f: Finding) -> dict[str, Any]:
    f.updated_at = now_iso()
    run = await s.get(Run, f.run_id) if f.run_id else None
    return finding_dict(f, run.name if run else None)


async def _body(request: Request) -> bytes:
    too_large = HTTPException(413, f"File too large (max {MAX_FILE_BYTES // 1_000_000} MB)")
    declared = request.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > MAX_FILE_BYTES:  # refused before reading the body
        raise too_large
    data = bytearray()
    async for chunk in request.stream():
        data.extend(chunk)
        if len(data) > MAX_FILE_BYTES:
            raise too_large
    if not data:
        raise bad_request("The file is empty")
    return bytes(data)


@router.post("/attachments", response_model=FindingOut)
async def add_attachment(
    finding_id: str,
    request: Request,
    filename: str = Query("file", max_length=1000),
    caption: str = Query("", max_length=MAX_CAPTION),
    st: AppState = Depends(state),
) -> dict[str, Any]:
    """Attach a file. The body is the raw file; its type is read from the content."""
    data = await _body(request)
    media_type = sniff(data)
    # In a thread: a file made of thousands of tiny parts takes seconds to walk.
    if await asyncio.to_thread(pixels, data, media_type) > MAX_PIXELS:
        raise bad_request(f"The image is larger than {MAX_PIXELS // 1_000_000} megapixels")
    data = await asyncio.to_thread(strip_metadata, data, media_type)
    async with st.db.write() as s:
        f = await _finding(s, finding_id)
        if len(f.attachments) >= MAX_FILES:
            raise bad_request(f"A finding holds at most {MAX_FILES} files")
        if sum(a.size for a in f.attachments) + len(data) > MAX_FINDING_BYTES:
            raise HTTPException(413, f"A finding holds at most {MAX_FINDING_BYTES // 1_000_000} MB of files")
        f.attachments.append(
            Attachment(
                id=new_id(),
                filename=clean_name(filename, media_type),
                media_type=media_type,
                size=len(data),
                sha256=hashlib.sha256(data).hexdigest(),
                caption=caption.strip(),
                position=max((a.position for a in f.attachments), default=-1) + 1,
                created_at=now_iso(),
                data=data,
            )
        )
        await s.flush()
        return await _out(s, f)


@router.get("/attachments/{attachment_id}")
async def get_attachment(
    finding_id: str, attachment_id: str, download: bool = False, st: AppState = Depends(state)
) -> Response:
    async with st.db.session() as s:
        row = (
            await s.execute(
                select(Attachment.filename, Attachment.media_type, Attachment.data).where(
                    Attachment.id == attachment_id, Attachment.finding_id == finding_id
                )
            )
        ).one_or_none()
    if row is None:
        raise not_found("Attachment not found")
    inline = row.media_type in IMAGE_TYPES and not download
    headers = {
        "Content-Disposition": "inline",
        # Served on the app's own origin: never sniffed, never run, not embeddable by another site.
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; sandbox",
        "Cross-Origin-Resource-Policy": "same-origin",
    }
    if not inline:
        headers |= attachment(row.filename)
    return Response(row.data, media_type=row.media_type, headers=headers)


@router.patch("/attachments/{attachment_id}", response_model=FindingOut)
async def patch_attachment(
    finding_id: str, attachment_id: str, body: AttachmentPatch, st: AppState = Depends(state)
) -> dict[str, Any]:
    async with st.db.write() as s:
        f = await _finding(s, finding_id)
        _attachment(f, attachment_id).caption = body.caption.strip()
        return await _out(s, f)


@router.put("/attachment-order", response_model=FindingOut)
async def order_attachments(
    finding_id: str, body: AttachmentOrder, st: AppState = Depends(state)
) -> dict[str, Any]:
    async with st.db.write() as s:
        f = await _finding(s, finding_id)
        if sorted(body.ids) != sorted(a.id for a in f.attachments):
            raise bad_request("Name every attachment of the finding once")
        for a in f.attachments:
            a.position = body.ids.index(a.id)
        f.attachments.sort(key=lambda a: a.position)
        return await _out(s, f)


@router.delete("/attachments/{attachment_id}", response_model=FindingOut)
async def delete_attachment(
    finding_id: str, attachment_id: str, st: AppState = Depends(state)
) -> dict[str, Any]:
    async with st.db.write() as s:
        f = await _finding(s, finding_id)
        f.attachments.remove(_attachment(f, attachment_id))
        await s.flush()
        return await _out(s, f)


def _entry(body: ManualEvidence, entry_id: str, added_at: str) -> dict[str, Any]:
    return {"kind": "manual", "id": entry_id, "added_at": added_at, **body.model_dump()}


@router.post("/manual-evidence", response_model=FindingOut)
async def add_manual(finding_id: str, body: ManualEvidence, st: AppState = Depends(state)) -> dict[str, Any]:
    async with st.db.write() as s:
        f = await _finding(s, finding_id)
        have = list(f.evidence or [])
        if sum(e.get("kind") == "manual" for e in have) >= MAX_MANUAL_ENTRIES:
            raise bad_request(f"A finding holds at most {MAX_MANUAL_ENTRIES} entries added by hand")
        f.evidence = [*have, _entry(body, new_id(), now_iso())]
        return await _out(s, f)


@router.put("/manual-evidence/{entry_id}", response_model=FindingOut)
async def edit_manual(
    finding_id: str, entry_id: str, body: ManualEvidence, st: AppState = Depends(state)
) -> dict[str, Any]:
    async with st.db.write() as s:
        f = await _finding(s, finding_id)
        old = next((e for e in f.evidence or [] if e.get("id") == entry_id), None)
        if old is None:
            raise not_found("Evidence not found")
        f.evidence = [
            _entry(body, entry_id, old.get("added_at") or "") if e is old else e for e in f.evidence
        ]
        return await _out(s, f)


@router.delete("/manual-evidence/{entry_id}", response_model=FindingOut)
async def delete_manual(finding_id: str, entry_id: str, st: AppState = Depends(state)) -> dict[str, Any]:
    async with st.db.write() as s:
        f = await _finding(s, finding_id)
        if not any(e.get("id") == entry_id for e in f.evidence or []):
            raise not_found("Evidence not found")
        f.evidence = [e for e in f.evidence if e.get("id") != entry_id]
        return await _out(s, f)
