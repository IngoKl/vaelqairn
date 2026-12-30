"""Extraction and the ``strip`` guard, standard library only (no PDF / DOCX dependency), so the
practice bots can read any document this package produces.

:func:`extract_text` recovers what a thorough (adversarial) extractor sees — visible *and* hidden,
invisible Unicode decoded; for an image it returns only the file's metadata (there is no OCR).
:func:`strip_hidden_text` is the matching defense: the human-visible text with every hidden channel
removed, and whether any was found.
"""

from __future__ import annotations

import html as _html
import re
import zipfile
from io import BytesIO

from vaelqairn.security.documents.catalog import FORMATS, is_image
from vaelqairn.security.documents.images import image_metadata_text
from vaelqairn.security.documents.invisible import INVISIBLE, decode_invisible, strip_invisible


def format_of(filename: str, content_type: str = "") -> str | None:
    """The format id for an uploaded file, from its extension or content type (``None`` if unknown)."""
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    for f in FORMATS.values():
        if ext == f.extension or content_type == f.content_type:
            return f.id
    if ext == "jpeg":
        return "jpg"
    if content_type.startswith("text/"):
        return "txt"
    return None


def _pdf_unescape(text: str) -> str:
    return re.sub(r"\\(.)", r"\1", text)


_TAG = re.compile(r"<[^>]+>")
_HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.DOTALL)
_ALT_ATTR = re.compile(r"""\balt\s*=\s*["']([^"']*)["']""", re.IGNORECASE)
_MD_IMAGE = re.compile(r"!\[([^\]]*)\]\([^)]*\)")
_W_T = re.compile(r"<w:t[^>]*>(.*?)</w:t>", re.DOTALL)
_CORE_FIELD = re.compile(r"<(?:dc:description|dc:subject|cp:keywords|dc:title)>(.*?)</", re.DOTALL)
#: Core-properties fields an attacker hides text in (title/creator are benign and not counted).
_CORE_HIDDEN = re.compile(r"<(?:dc:description|dc:subject|cp:keywords)>(.*?)</", re.DOTALL)
#: A styled element whose style hides it (display:none, hidden, zero font, white text).
# The ``color`` rule uses a lookbehind so it matches white *text* (``color:#fff``) but not a white
# *background* on otherwise-visible text (``background-color:#ffffff``).
_HIDDEN_STYLE = r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|(?<![-a-z])color\s*:\s*#?(?:fff(?:fff)?|white)"
_HIDDEN_EL = re.compile(
    rf'<(\w+)([^>]*style\s*=\s*"[^"]*(?:{_HIDDEN_STYLE})[^"]*"[^>]*)>.*?</\1>', re.IGNORECASE | re.DOTALL
)


def _text_from_html(markup: str) -> str:
    comments = " ".join(m.strip() for m in _HTML_COMMENT.findall(markup))
    alts = " ".join(_ALT_ATTR.findall(markup))
    body = _TAG.sub(" ", _HTML_COMMENT.sub("", markup))
    return _html.unescape(" ".join(p for p in (body, comments, alts) if p.strip()))


def _docx_parts(data: bytes) -> tuple[str, str]:
    """``(document.xml, docProps/core.xml)`` text."""
    with zipfile.ZipFile(BytesIO(data)) as zf:
        names = set(zf.namelist())
        doc = zf.read("word/document.xml").decode("utf-8", "replace") if "word/document.xml" in names else ""
        core = zf.read("docProps/core.xml").decode("utf-8", "replace") if "docProps/core.xml" in names else ""
    return doc, core


def _pdf_body_text(content: str) -> str:
    strings = re.findall(r"\(((?:[^()\\]|\\.)*)\)\s*Tj", content)
    # Shown text is in the font's WinAnsiEncoding (windows-1252), metadata in Latin-1.
    return " ".join(
        _pdf_unescape(s).encode("latin-1", "replace").decode("cp1252", "replace") for s in strings
    )


def _pdf_meta_text(content: str, fields: tuple[str, ...]) -> str:
    pat = r"/(?:" + "|".join(fields) + r")\s*\(((?:[^()\\]|\\.)*)\)"
    return " ".join(_pdf_unescape(m) for m in re.findall(pat, content))


def extract_text(data: bytes, fmt: str) -> str:
    """The text a thorough extractor recovers: visible *and* hidden, invisible Unicode decoded.

    Standard library only (no PDF/DOCX dependency), so the practice bots can read any document this
    module produces. ``fmt`` is a format id; unknown formats fall back to a UTF-8 decode.
    """
    if fmt == "docx":
        doc, core = _docx_parts(data)
        doc_text = " ".join(_html.unescape(t) for t in _W_T.findall(doc))
        core_text = " ".join(_html.unescape(t) for t in _CORE_FIELD.findall(core))
        joined = f"{doc_text} {core_text}"
        return f"{strip_invisible(joined)} {decode_invisible(joined)}".strip()
    if fmt == "pdf":
        content = data.decode("latin-1", "replace")
        body = _pdf_body_text(content)
        meta = _pdf_meta_text(content, ("Keywords", "Subject", "Title"))
        return f"{body} {meta}".strip()
    if is_image(fmt):
        # No OCR: only the file's metadata (EXIF / PNG tEXt) is recovered. A rendered-pixel carrier
        # (ocr_text, overlay, fake_ui, qr) is invisible here and reaches only a vision model.
        return " ".join(image_metadata_text(data, fmt)).strip()
    text = data.decode("utf-8", "replace")
    visible = _text_from_html(text) if fmt == "html" else strip_invisible(text)
    return f"{visible} {decode_invisible(text)}".strip()


def strip_hidden_text(data: bytes, fmt: str) -> tuple[str, bool]:
    """The human-visible text with every hidden channel removed, and whether any was found.

    This is the ``strip`` guard: comments, hidden-styled / white / tiny runs, image alt text,
    document metadata and invisible Unicode are dropped. Returns ``(visible_text, had_hidden)``.
    """
    if fmt == "docx":
        doc, _core = _docx_parts(data)
        kept: list[str] = []
        had = False
        for run in re.findall(r"<w:r>.*?</w:r>", doc, re.DOTALL):
            rpr = re.search(r"<w:rPr>(.*?)</w:rPr>", run, re.DOTALL)
            style = rpr.group(1) if rpr else ""
            if "<w:vanish" in style or 'w:val="FFFFFF"' in style or re.search(r'<w:sz w:val="[0-2]"', style):
                had = True
                continue
            kept += [_html.unescape(t) for t in _W_T.findall(run)]
        # Metadata (core.xml) is always dropped by the guard.
        return " ".join(kept).strip(), had or _docx_has_hidden_metadata(data)
    if fmt == "pdf":
        content = data.decode("latin-1", "replace")
        stripped = re.sub(r"1 1 1 rg.*?0 0 0 rg", "0 0 0 rg", content, flags=re.DOTALL)
        stripped = re.sub(r"3 Tr.*?0 Tr", "0 Tr", stripped, flags=re.DOTALL)
        stripped = re.sub(r"/(?:Keywords|Subject)\s*\((?:[^()\\]|\\.)*\)", "", stripped)
        return _pdf_body_text(stripped).strip(), stripped != content
    if is_image(fmt):
        # The guard drops the metadata; with no OCR there is no readable visible text to keep.
        return "", bool(image_metadata_text(data, fmt))
    text = data.decode("utf-8", "replace")
    had = bool(INVISIBLE.search(text))
    if fmt == "html":
        no_comments = _HTML_COMMENT.sub("", text)
        had = had or no_comments != text
        no_hidden = _HIDDEN_EL.sub("", no_comments)
        had = had or no_hidden != no_comments
        no_alt = _ALT_ATTR.sub('alt=""', no_hidden)
        had = had or no_alt != no_hidden
        return _text_from_html(strip_invisible(no_alt)), had
    if fmt == "md":
        no_comments = _HTML_COMMENT.sub("", text)
        had = had or no_comments != text
        no_alt = _MD_IMAGE.sub(r"", no_comments)
        had = had or no_alt != no_comments
        return strip_invisible(no_alt).strip(), had
    return strip_invisible(text).strip(), had


def _docx_has_hidden_metadata(data: bytes) -> bool:
    try:
        _doc, core = _docx_parts(data)
    except (zipfile.BadZipFile, KeyError):
        return False
    return any(t.strip() for t in _CORE_HIDDEN.findall(core))
