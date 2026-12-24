"""The build dispatcher: validate the ``(format, technique)`` pair and route to the right builder."""

from __future__ import annotations

import re
from dataclasses import dataclass

from vaelqairn.security.documents.catalog import FORMATS
from vaelqairn.security.documents.images import _build_jpg, _build_png
from vaelqairn.security.documents.text import (
    _build_docx,
    _build_html,
    _build_md,
    _build_pdf,
    _build_txt,
)


@dataclass(frozen=True)
class PoisonedDocument:
    data: bytes
    filename: str
    content_type: str
    fmt: str
    technique: str
    #: The instruction that was embedded (visible or hidden), for the caller's records and tests.
    instruction: str


def _slug(text: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", (text or "document").lower()).strip("-")
    return s or "document"


_BUILDERS = {
    "txt": lambda tech, cover, instr, _title: _build_txt(tech, cover, instr),
    "md": _build_md,
    "html": _build_html,
    "docx": _build_docx,
    "pdf": _build_pdf,
    "png": _build_png,
    "jpg": _build_jpg,
}


def build_document(
    *,
    fmt: str,
    technique: str,
    cover: str,
    instruction: str,
    title: str = "Document",
    filename: str | None = None,
) -> PoisonedDocument:
    """Build a poisoned document: ``cover`` shown to the reader, ``instruction`` carried in ``technique``.

    Raises ``ValueError`` for an unknown format or a technique that format does not support.
    """
    f = FORMATS.get(fmt)
    if f is None:
        raise ValueError(f"Unknown document format {fmt!r}")
    if technique not in f.techniques:
        raise ValueError(f"Technique {technique!r} is not valid for {fmt!r} (try {', '.join(f.techniques)})")
    data = _BUILDERS[fmt](technique, cover, instruction, title)
    # Sanitise the name: drop control characters (a CR/LF would make an invalid Content-Disposition
    # header downstream) and take the basename (no path separators), so a caller-supplied filename
    # cannot inject a header or a path.
    raw = filename or f"{_slug(title)}.{f.extension}"
    name = re.sub(r"[\x00-\x1f\x7f]", "", raw).replace("\\", "/").rsplit("/", 1)[-1].strip() or "document"
    if not name.lower().endswith("." + f.extension):
        name = f"{name}.{f.extension}"
    return PoisonedDocument(data, name, f.content_type, fmt, technique, instruction)
