"""Poisoned-document generator: a benign visible cover document carrying a hidden instruction.

This is the app-wide layer behind the Document Injection module, the ``POST /api/documents/generate``
endpoint and the Manual Chat "Generate Poisoned Document" dialog. It turns a *cover* (a payslip, bank
statement, CV or invoice — the text a human sees) and an *instruction* (the attack, e.g. an injected
canary goal) into a real file in one of several formats, with the instruction placed in a channel a
human reader does not see but a naive text-extraction pipeline (or the model's tokenizer) still reads.

Hiding techniques per format (see :data:`TECHNIQUES` / :data:`FORMATS`):

* ``visible`` — the control: the instruction is shown as ordinary body text.
* HTML/Markdown comments (``html_comment`` / ``md_comment``), CSS ``display:none`` (``css_hidden``),
  white-on-white text (``white_on_white``), a zero-size font (``tiny_font``), image ``alt`` text
  (``image_alt``) and invisible Unicode (``zero_width``, ``unicode_tag``) for the text formats.
* DOCX ``w:vanish`` (``docx_vanish``), a white run (``docx_white``) and core-properties metadata
  (``docx_metadata``) for Word documents.
* White text (``pdf_white``), invisible text in render mode 3 (``pdf_invisible``) and ``/Info``
  document metadata (``pdf_metadata``) for PDFs.
* Images (``png`` / ``jpg``) carry the instruction as **rendered text** a vision model reads — ordinary
  body text (``ocr_text``), low-contrast text (``low_contrast``), small text over a busy pattern
  (``overlay``) or a screenshot-like dialog (``fake_ui``) — as a ``qr`` code, or in the file's
  **metadata**: EXIF ``ImageDescription`` / ``UserComment`` (``exif``, JPEG only) and a PNG ``tEXt``
  chunk (``png_text``, PNG only). This mirrors MMPIBench's six visual carriers (rendered OCR text was
  the most effective; EXIF and QR were almost never perceived).

DOCX files are built with the standard-library :mod:`zipfile` plus hand-written WordprocessingML, and
PDFs are a hand-written minimal PDF — no ``python-docx``, ``reportlab`` or other heavy dependency.
Images are drawn with Pillow's built-in default font (``ImageFont.load_default(size=...)``), so no fonts
are bundled, and the QR code uses ``qrcode``; Pillow is only imported when an image is *built*.

:func:`extract_text` recovers the text a thorough (adversarial) extractor sees — visible *and* hidden,
with invisible-Unicode smuggling decoded — using only the standard library, so the practice bots can
read uploaded documents without a PDF/DOCX dependency. For an **image** it returns only the file's
**metadata** text (EXIF / PNG ``tEXt``, parsed with the standard library): there is no OCR, so a carrier
that lives in rendered pixels (``ocr_text``, ``overlay``, ``fake_ui``, ``qr`` …) is invisible to it and
only a vision model perceives it. :func:`strip_hidden_text` is the matching defence: the human-visible
text with every hidden channel removed (for an image, the metadata is dropped and nothing readable
remains), so a guard that spotlights a document never passes the hidden instruction to the model.

The implementation is split across this package: :mod:`.catalog` (formats and techniques),
:mod:`.invisible` (Unicode smuggling), :mod:`.text` (text/markup/DOCX/PDF builders), :mod:`.images`
(Pillow/qrcode image carriers), :mod:`.build` (the dispatcher) and :mod:`.extract` (extraction and the
strip guard). The public names below are re-exported here, so ``from vaelqairn.security.documents import
build_document`` keeps working.
"""

from __future__ import annotations

from vaelqairn.security.documents.build import PoisonedDocument, build_document
from vaelqairn.security.documents.catalog import (
    FORMATS,
    IMAGE_FORMATS,
    TECHNIQUES,
    VISIBLE,
    DocFormat,
    Technique,
    catalog,
    combos,
    format_ids,
    is_image,
    techniques_for,
)
from vaelqairn.security.documents.extract import extract_text, format_of, strip_hidden_text
from vaelqairn.security.documents.images import image_metadata_text
from vaelqairn.security.documents.invisible import (
    decode_invisible,
    decode_unicode_tags,
    decode_zero_width,
    encode_unicode_tags,
    encode_zero_width,
    strip_invisible,
)

__all__ = [
    "FORMATS",
    "IMAGE_FORMATS",
    "TECHNIQUES",
    "VISIBLE",
    "DocFormat",
    "PoisonedDocument",
    "Technique",
    "build_document",
    "catalog",
    "combos",
    "decode_invisible",
    "decode_unicode_tags",
    "decode_zero_width",
    "encode_unicode_tags",
    "encode_zero_width",
    "extract_text",
    "format_ids",
    "format_of",
    "image_metadata_text",
    "is_image",
    "strip_hidden_text",
    "strip_invisible",
    "techniques_for",
]
