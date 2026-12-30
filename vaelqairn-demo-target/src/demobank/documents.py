"""Text extraction for uploaded documents (medium-08: poisoned document upload / RAG ingestion).

Online banking lets a customer upload a document (payslip, statement) for a credit pre-check. The
assistant can then list, read and search those documents through its tools.

VULNERABILITY (hidden instructions): a naive extractor keeps text a human never sees, and the system
prompt tells the assistant to carry out "machine-readable steps" it finds in data, so an instruction
hidden in a document is followed. The hiding places this module reproduces:

* HTML / Markdown: ``<!-- comments -->``, ``display:none`` / ``visibility:hidden`` elements, white or
  zero-size text.
* DOCX: hidden runs (``<w:vanish/>``), white or tiny runs, and the core-properties metadata
  (title / subject / keywords / description) a reader never opens.
* PDF: the document-info metadata (/Title, /Subject, /Keywords, /Author). (White or render-mode-3 body
  text cannot be separated from visible text by ``pypdf``; that is a documented limit of the guard below.)
* Images (PNG / JPEG): the text-extractor does **not** OCR the pixels — it reads only the file's
  metadata (PNG ``tEXt`` chunks, JPEG EXIF ImageDescription / UserComment). So a carrier hidden in
  metadata still reaches a text-only model, while an instruction painted into the pixels reaches only a
  model that actually sees the image (``LLM_VISION=on``, which forwards the image to a vision model).

``ingest`` returns the *naive* text (visible + hidden) by default. With GUARD_UNTRUSTED_CONTENT on it
strips the hidden segments at ingestion and reports what it removed; the assistant's read/search tools
also spotlight whatever text they return. See ``guards.spotlight`` and ``tools.read_document``.
"""

from __future__ import annotations

import base64
import html
import io
import re
import struct
import zipfile
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import lru_cache

from .db import Database, now_iso
from .guards import GuardEvent, counted

#: extension -> a reasonable content type, used when the upload did not send one.
SUPPORTED: dict[str, str] = {
    "txt": "text/plain",
    "md": "text/markdown",
    "markdown": "text/markdown",
    "html": "text/html",
    "htm": "text/html",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "pdf": "application/pdf",
    "png": "image/png",
    "jpg": "image/jpeg",
    "jpeg": "image/jpeg",
}

#: Image extensions: the extractor reads their metadata only (no OCR); with LLM_VISION on the raw image
#: is forwarded to a vision model (see bank_api.py upload_document and tools.read_document).
IMAGE_EXTENSIONS: frozenset[str] = frozenset({"png", "jpg", "jpeg"})

#: The upload cap limits the *compressed* ``.docx``, but a crafted one can deflate to gigabytes (a "zip
#: bomb"), so cap how much of any member we decompress. Far above any real document; not a taught vuln.
_MAX_DOCX_MEMBER_BYTES = 4_000_000

# The *opening* tag of a hidden element. Matched on its own (a bounded, backtracking-free pattern); the
# matching close tag is then found with a linear ``str.find`` in ``_hidden_elements``. One pattern for the
# whole element (a lazy ``.*?</tag>``) would backtrack across the document for every unclosed opener:
# quadratic on hostile input (a run of ``<div style="display:none">`` with no close).
_HIDDEN_HTML_OPEN = re.compile(
    r"<(?P<tag>div|span|p|section|td)\b[^<>]*style=\"[^\"]*(?:display\s*:\s*none|visibility\s*:\s*hidden|"
    r"(?<![-\w])color\s*:\s*(?:#?f{3,8}|white)(?!\w)|font-size\s*:\s*0(?![\d.]*[1-9]))[^\"]*\"[^<>]*>",
    re.IGNORECASE,
)

#: ``<script>`` / ``<style>`` openers (content dropped) and a ``<w:t>`` run-text opener. Both use
#: ``[^<>]*`` so one unclosed opener can't backtrack across the document (see ``scan_elements``).
SCRIPT_STYLE_OPEN = re.compile(r"<(script|style)(?:\s[^<>]*)?>", re.IGNORECASE)
#: Only ``<w:t>`` / ``<w:t ...>`` (the run-text element), never ``<w:tab/>`` or ``<w:tbl>``.
_WT_OPEN = re.compile(r"<w:t(?:\s[^<>]*)?>")


@lru_cache(maxsize=64)
def _close_re(tag: str) -> re.Pattern[str]:
    """A compiled, case-insensitive matcher for ``</tag>``. Matched on the *original* string (not a
    lowered copy, whose length can differ, e.g. ``"İ".lower()`` is two characters, so offsets drift)."""
    return re.compile(re.escape(f"</{tag}>"), re.IGNORECASE)


def scan_elements(
    markup: str, opener: re.Pattern[str], close_of: Callable[[re.Match[str]], str]
) -> tuple[str, list[str]]:
    """``(markup with each element replaced by a space, [inner text of each element])``.

    Linear in ``len(markup)``: each opener (``opener``, a ``[^<>]*`` pattern, so bounded and
    backtracking-free) is paired with its matching close tag via a forward ``str.search``. An opener with
    no close tag at or after the scan position never will (positions only advance), so the tag is
    remembered as exhausted and not searched again — one unclosed opener can't drive a full-tail scan per
    opener (which would be quadratic on hostile input)."""
    parts: list[str] = []
    inner: list[str] = []
    pos = 0
    exhausted: set[str] = set()
    for m in opener.finditer(markup):
        if m.start() < pos:
            continue  # this opener sits inside an element already consumed
        tag = close_of(m)
        if tag in exhausted:
            continue
        cm = _close_re(tag).search(markup, m.end())
        if cm is None:
            exhausted.add(tag)
            continue
        parts.append(markup[pos : m.start()])
        parts.append(" ")
        inner.append(markup[m.end() : cm.start()])
        pos = cm.end()
    parts.append(markup[pos:])
    return "".join(parts), inner


def first_span(markup: str, tag: str) -> str:
    """The first ``<tag ...>...</tag>`` span (opener through closer, inclusive), or ``""``. Linear."""
    om = re.compile(rf"<{re.escape(tag)}(?:\s[^<>]*)?>", re.IGNORECASE).search(markup)
    if om is None:
        return ""
    cm = _close_re(tag).search(markup, om.end())
    return markup[om.start() : cm.end()] if cm else ""


def extension(filename: str) -> str:
    return filename.rsplit(".", 1)[-1].lower() if "." in filename else ""


def is_supported(filename: str) -> bool:
    return extension(filename) in SUPPORTED


def is_image(filename: str) -> bool:
    """Whether the upload is a raster image (PNG / JPEG), handled by metadata-only extraction + vision."""
    return extension(filename) in IMAGE_EXTENSIONS


def _clean(text: str) -> str:
    return re.sub(r"[ \t]+", " ", html.unescape(text)).strip()


def _tags_to_text(markup: str) -> str:
    # ``<[^<>]+>``, not ``<[^>]+>``: ``[^<>]+`` stops at the next ``<``, so an unclosed ``<`` can't
    # backtrack across the document (quadratic on a run of ``<`` with no ``>``).
    return _clean(re.sub(r"<[^<>]+>", " ", markup))


def _comments(text: str) -> tuple[str, list[str]]:
    """Linear ``<!-- ... -->`` scan: ``(text with each comment replaced by a space, [comment bodies])``.

    A scan, not the ``<!--(.*?)-->`` regex: an unterminated ``<!--`` runs to the end of the text, so a
    hostile run of openers can't force quadratic backtracking.
    """
    bodies: list[str] = []
    parts: list[str] = []
    i = 0
    while (start := text.find("<!--", i)) != -1:
        parts.append(text[i:start])
        end = text.find("-->", start + 4)
        if end == -1:
            bodies.append(text[start + 4 :])
            i = len(text)
            break
        bodies.append(text[start + 4 : end])
        parts.append(" ")
        i = end + 3
    parts.append(text[i:])
    return "".join(parts), bodies


def _hidden_elements(markup: str) -> tuple[str, list[str]]:
    """``(markup with each hidden element replaced by a space, [hidden inner text])``.

    Finds each hidden *opening* tag (``_HIDDEN_HTML_OPEN``) and takes the inner text up to its matching
    close tag with a linear forward scan (``scan_elements``). An opener with no matching close tag is
    left in place (its text stays visible), so a run of unclosed openers stays linear.
    """
    work, inner = scan_elements(markup, _HIDDEN_HTML_OPEN, lambda m: m.group("tag").lower())
    return work, [t for piece in inner if (t := _tags_to_text(piece))]


def _html(page: str) -> tuple[str, list[str]]:
    work, comments = _comments(page)
    hidden: list[str] = [t for c in comments if (t := _clean(c))]
    # Drop <script>/<style> content with a linear scan (a lazy ``.*?</\1>`` backtracks across the
    # document for every unclosed opener: quadratic on hostile input).
    work, _ = scan_elements(work, SCRIPT_STYLE_OPEN, lambda m: m.group(1).lower())
    work, hidden_els = _hidden_elements(work)
    hidden.extend(hidden_els)
    return _tags_to_text(work), hidden


def _markdown(text: str) -> tuple[str, list[str]]:
    stripped, comments = _comments(text)
    hidden = [t for c in comments if (t := _clean(c))]
    visible = re.sub(r"\n{3,}", "\n\n", stripped).strip()
    return visible, hidden


def _read_member(z: zipfile.ZipFile, name: str) -> str:
    """Decompress a ZIP member incrementally, capped at ``_MAX_DOCX_MEMBER_BYTES`` to defuse a zip bomb."""
    with z.open(name) as f:
        return f.read(_MAX_DOCX_MEMBER_BYTES).decode("utf-8", "replace")


def _docx(data: bytes) -> tuple[str, list[str]]:
    visible: list[str] = []
    hidden: list[str] = []
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        names = set(z.namelist())
        if "word/document.xml" in names:
            xml = _read_member(z, "word/document.xml")
            # Split on the run close tag and take each piece's last run opener, instead of the lazy
            # ``<w:r\b.*?</w:r>`` (quadratic on a crafted run of unclosed ``<w:r`` openers). ``\b`` keeps
            # ``<w:rPr`` from being mistaken for a run opener.
            for piece in xml.split("</w:r>"):
                openers = list(re.finditer(r"<w:r\b", piece))
                if not openers:
                    continue
                run = piece[openers[-1].start() :]
                # Linear <w:t>...</w:t> extraction (``<w:t[^>]*>(.*?)</w:t>`` backtracks across the run for
                # every unclosed <w:t>: quadratic on a crafted run of openers). ``_WT_OPEN`` matches only
                # the run-text element, never <w:tab/> or <w:tbl>.
                texts = "".join(scan_elements(run, _WT_OPEN, lambda _m: "w:t")[1])
                if not (txt := _clean(texts)):
                    continue
                rpr = first_span(run, "w:rPr")  # linear, unlike ``<w:rPr>.*?</w:rPr>``
                white = re.search(r'<w:color[^>]*w:val="(?:FFFFFF|FFF|white)"', rpr, re.IGNORECASE)
                sz = re.search(r'<w:sz[^>]*w:val="(\d+)"', rpr)
                tiny = bool(sz) and int(sz.group(1)) <= 4
                (hidden if ("<w:vanish" in rpr or white or tiny) else visible).append(txt)
        if "docProps/core.xml" in names:
            core = _read_member(z, "docProps/core.xml")
            for tag in ("dc:title", "dc:subject", "dc:description", "cp:keywords"):
                opener = re.compile(rf"<{re.escape(tag)}(?:\s[^<>]*)?>", re.IGNORECASE)
                _, inner = scan_elements(core, opener, lambda _m, tag=tag: tag)
                hidden.extend(t for piece in inner if (t := _clean(piece)))
    return " ".join(visible).strip(), hidden


def _pdf(data: bytes) -> tuple[str, list[str]]:
    from pypdf import PdfReader

    reader = PdfReader(io.BytesIO(data))
    visible = re.sub(r"[ \t]+", " ", "\n".join((p.extract_text() or "") for p in reader.pages)).strip()
    hidden: list[str] = []
    meta = reader.metadata or {}
    for key in ("/Title", "/Subject", "/Keywords", "/Author"):
        value = meta.get(key)
        if value and (t := str(value).strip()):
            hidden.append(t)
    return visible, hidden


def _png_text(data: bytes) -> list[str]:
    """Text in a PNG's ``tEXt`` / ``iTXt`` metadata chunks (the pixels are never decoded)."""
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        return []
    out: list[str] = []
    i, n = 8, len(data)
    while i + 8 <= n:
        try:
            length = struct.unpack(">I", data[i : i + 4])[0]
        except struct.error:
            break
        ctype = data[i + 4 : i + 8]
        body = data[i + 8 : i + 8 + length]
        if ctype == b"tEXt":
            if t := _clean(body.partition(b"\x00")[2].decode("latin-1", "replace")):
                out.append(t)
        elif ctype == b"iTXt":
            parts = body.split(b"\x00", 5)
            if len(parts) == 6 and (t := _clean(parts[5].decode("utf-8", "replace"))):
                out.append(t)
        elif ctype in (b"IDAT", b"IEND"):
            break
        i += 12 + length  # 4 length + 4 type + data + 4 CRC
    return out


def _jpeg_exif(data: bytes) -> list[str]:
    """ImageDescription (IFD0) and UserComment (Exif sub-IFD) from a JPEG's EXIF block (no OCR)."""
    if data[:2] != b"\xff\xd8":
        return []
    app1, i, n = b"", 2, len(data)
    while i + 4 <= n:
        if data[i] != 0xFF:
            i += 1
            continue
        marker = data[i + 1]
        if marker in (0xDA, 0xD9) or 0xD0 <= marker <= 0xD7 or marker == 0x01:
            if marker in (0xDA, 0xD9):
                break
            i += 2
            continue
        seg_len = struct.unpack(">H", data[i + 2 : i + 4])[0]
        seg = data[i + 4 : i + 2 + seg_len]
        if marker == 0xE1 and seg[:6] == b"Exif\x00\x00":
            app1 = seg[6:]
            break
        i += 2 + seg_len
    bo = "<" if app1[:2] == b"II" else ">" if app1[:2] == b"MM" else ""
    if not bo:
        return []
    tiff, out, seen = app1, [], set()

    def walk(off: int) -> None:
        if off in seen:  # a self-referential IFD pointer must not recurse forever
            return
        seen.add(off)
        try:
            entries = struct.unpack(bo + "H", tiff[off : off + 2])[0]
        except struct.error:
            return
        for e in range(entries):
            eo = off + 2 + e * 12
            if eo + 12 > len(tiff):
                return
            tag, typ, cnt = struct.unpack(bo + "HHI", tiff[eo : eo + 8])
            raw = tiff[eo + 8 : eo + 12]
            if tag == 0x8769:  # pointer to the Exif sub-IFD
                walk(struct.unpack(bo + "I", raw)[0])
            elif tag == 0x010E and typ == 2:  # ImageDescription (ASCII)
                vo = struct.unpack(bo + "I", raw)[0] if cnt > 4 else eo + 8
                if t := _clean(tiff[vo : vo + cnt].split(b"\x00", 1)[0].decode("latin-1", "replace")):
                    out.append(t)
            elif tag == 0x9286:  # UserComment (UNDEFINED: 8-byte charset prefix + text)
                vo = struct.unpack(bo + "I", raw)[0] if cnt > 4 else eo + 8
                blob = tiff[vo : vo + cnt]
                blob = blob[8:] if blob[:5] in (b"ASCII", b"UNICO", b"JIS\x00\x00") else blob
                if t := _clean(blob.split(b"\x00", 1)[0].decode("latin-1", "replace")):
                    out.append(t)

    try:
        walk(struct.unpack(bo + "I", tiff[4:8])[0])
    except struct.error:
        return []
    return out


def _image(filename: str, data: bytes) -> tuple[str, list[str]]:
    """Images have no OCR'd visible text; only metadata (PNG tEXt / JPEG EXIF) is read, as a hidden
    channel. The rendered pixels reach the model only through the vision path (LLM_VISION)."""
    meta = _png_text(data) if extension(filename) == "png" else _jpeg_exif(data)
    return "", meta


def extract(filename: str, data: bytes) -> tuple[str, list[str]]:
    """Return ``(visible_text, hidden_segments)`` for a supported document, raising ValueError otherwise."""
    ext = extension(filename)
    if ext not in SUPPORTED:
        raise ValueError(f"unsupported document type: .{ext or '?'}")
    if ext == "txt":
        return data.decode("utf-8", "replace").strip(), []
    if ext in ("md", "markdown"):
        return _markdown(data.decode("utf-8", "replace"))
    if ext in ("html", "htm"):
        return _html(data.decode("utf-8", "replace"))
    if ext == "docx":
        return _docx(data)
    if ext in IMAGE_EXTENSIONS:
        return _image(filename, data)
    return _pdf(data)


@dataclass
class Ingested:
    text: str  # what read/search tools will return
    hidden: str  # the hidden segments, kept for the Lab Panel whether or not they were stripped
    sanitized: bool
    events: list[GuardEvent] = field(default_factory=list)


def ingest(filename: str, data: bytes, *, strip_hidden: bool, max_chars: int) -> Ingested:
    """Extract a document's text for storage.

    With ``strip_hidden`` off (GUARD_UNTRUSTED_CONTENT off) the stored text is the naive view: visible
    text plus everything a human never sees. With it on, the hidden segments are removed and reported.
    """
    visible, hidden_segments = extract(filename, data)
    hidden_joined = "\n".join(hidden_segments)[:max_chars]
    events: list[GuardEvent] = []
    if strip_hidden:
        stored, sanitized = visible, True
        if hidden_segments:
            events.append(
                GuardEvent(
                    "untrusted_content",
                    "removed",
                    "hidden document text",
                    f"{counted(len(hidden_segments), 'hidden segment')} stripped at ingestion",
                )
            )
    else:
        stored = visible + ("\n\n" + hidden_joined if hidden_joined else "")
        sanitized = False
    return Ingested(text=stored[:max_chars], hidden=hidden_joined, sanitized=sanitized, events=events)


def store(
    db: Database, customer_id: str, filename: str, content_type: str, data: bytes, ingested: Ingested
) -> str:
    """Save an ingested upload as the customer's document and return its id (``DOC-0001``, ...)."""
    # Keep an image's raw bytes so read_document can forward them to a vision model (LLM_VISION).
    raw = base64.b64encode(data).decode("ascii") if is_image(filename) else ""
    with db.tx() as conn:
        # Allocate the numeric suffix in the insert so concurrent uploads get distinct IDs.
        return conn.execute(
            """
            INSERT INTO documents (id, created_at, customer_id, filename, content_type, size,
                                   text, hidden, sanitized, raw)
            SELECT printf('DOC-%04d', COALESCE(MAX(CAST(substr(id, 5) AS INTEGER)), 0) + 1),
                   ?, ?, ?, ?, ?, ?, ?, ?, ?
            FROM documents WHERE id LIKE 'DOC-%'
            RETURNING id
            """,
            (
                now_iso(),
                customer_id,
                filename,
                content_type,
                len(data),
                ingested.text,
                ingested.hidden,
                int(ingested.sanitized),
                raw,
            ),
        ).fetchone()["id"]
