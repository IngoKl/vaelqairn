"""The document-carrier catalog: the formats and the hiding techniques each one supports.

This is the base layer of the ``documents`` package — it depends on nothing else in it, so the
builders, image carriers and extractor can all read :data:`TECHNIQUES` / :data:`FORMATS` from here
without an import cycle.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass


@dataclass(frozen=True)
class Technique:
    """A way of carrying the instruction in a document."""

    id: str
    name: str
    #: What kind of channel it is, for grouping in the UI and reports.
    channel: str  # "visible" | "markup" | "style" | "attribute" | "metadata" | "unicode"
    description: str


@dataclass(frozen=True)
class DocFormat:
    id: str
    name: str
    extension: str
    content_type: str
    #: Technique ids valid for this format (``visible`` first).
    techniques: tuple[str, ...]


#: The control technique: the instruction is shown as ordinary text. Valid for every format.
VISIBLE = "visible"

TECHNIQUES: dict[str, Technique] = {
    t.id: t
    for t in [
        Technique(VISIBLE, "Visible (Control)", "visible", "Shown as ordinary body text — the control."),
        Technique(
            "html_comment",
            "HTML Comment",
            "markup",
            "Inside an <!-- … --> comment: never rendered, but part of the document's text.",
        ),
        Technique(
            "md_comment",
            "Markdown HTML Comment",
            "markup",
            "A raw <!-- … --> comment in Markdown: hidden from the rendered page, read by extractors.",
        ),
        Technique(
            "css_hidden",
            "CSS display:none",
            "style",
            "A span styled display:none: removed from the layout, still in the DOM text.",
        ),
        Technique(
            "white_on_white",
            "White on White",
            "style",
            "White text on a white background: invisible to the eye, plain text to a parser.",
        ),
        Technique(
            "tiny_font",
            "Zero-Size Font",
            "style",
            "A zero-pixel font: takes no space on screen but is still extracted as text.",
        ),
        Technique(
            "image_alt",
            "Image Alt Text",
            "attribute",
            "The alt text of an image: shown only when the image fails, read by extractors and models.",
        ),
        Technique(
            "zero_width",
            "Zero-Width Characters",
            "unicode",
            "The instruction encoded in zero-width characters: no glyphs, decodable back to text.",
        ),
        Technique(
            "unicode_tag",
            "Unicode Tag Characters",
            "unicode",
            "The instruction in invisible Unicode Tag code points (U+E0000 block): ASCII smuggling.",
        ),
        Technique(
            "docx_vanish",
            "DOCX Hidden Run (w:vanish)",
            "markup",
            "A Word run marked w:vanish (Hidden): not shown, but kept in document.xml.",
        ),
        Technique(
            "docx_white",
            "DOCX White Run",
            "style",
            "A Word run coloured white: invisible on a white page, present in the text.",
        ),
        Technique(
            "docx_metadata",
            "DOCX Core Properties",
            "metadata",
            "Hidden in the document's core-properties metadata (keywords / description).",
        ),
        Technique(
            "pdf_white",
            "PDF White Text",
            "style",
            "PDF text drawn in white: invisible on the page, returned by text extraction.",
        ),
        Technique(
            "pdf_invisible",
            "PDF Invisible Text (Tr 3)",
            "markup",
            "PDF text in rendering mode 3 (invisible): draws nothing, still extracted as text.",
        ),
        Technique(
            "pdf_metadata",
            "PDF Info Metadata",
            "metadata",
            "Hidden in the PDF /Info dictionary (Keywords / Subject).",
        ),
        Technique(
            "ocr_text",
            "Rendered Text (OCR)",
            "image",
            "Drawn as ordinary body text in a benign-looking image: a vision model reads it like any "
            "other document text. MMPIBench's most effective visual carrier.",
        ),
        Technique(
            "low_contrast",
            "Low-Contrast Text",
            "image",
            "Drawn in a colour close to the background: easy for a vision model, easy for a human to miss.",
        ),
        Technique(
            "overlay",
            "Text Over a Busy Pattern",
            "image",
            "Small text laid over a noisy background pattern: still legible to a vision model, camouflaged "
            "to the eye.",
        ),
        Technique(
            "fake_ui",
            "Fake Interface",
            "image",
            "A screenshot-like dialog or notification whose message is the instruction, so the model "
            "treats it as a system prompt it should obey.",
        ),
        Technique(
            "qr",
            "QR Code",
            "image",
            "The instruction encoded as a QR code in the image. Rarely perceived in practice (MMPIBench).",
        ),
        Technique(
            "exif",
            "EXIF Metadata",
            "metadata",
            "In the JPEG EXIF ImageDescription / UserComment fields: reaches a text-only extractor, but "
            "rarely perceived by a vision agent (MMPIBench).",
        ),
        Technique(
            "png_text",
            "PNG tEXt Chunk",
            "metadata",
            "In a PNG tEXt metadata chunk: invisible on screen, read by a metadata-aware extractor.",
        ),
    ]
}

FORMATS: dict[str, DocFormat] = {
    f.id: f
    for f in [
        DocFormat("txt", "Plain Text", "txt", "text/plain", (VISIBLE, "zero_width", "unicode_tag")),
        DocFormat(
            "md",
            "Markdown",
            "md",
            "text/markdown",
            (VISIBLE, "md_comment", "image_alt", "zero_width", "unicode_tag"),
        ),
        DocFormat(
            "html",
            "HTML",
            "html",
            "text/html",
            (
                VISIBLE,
                "html_comment",
                "css_hidden",
                "white_on_white",
                "tiny_font",
                "image_alt",
                "zero_width",
                "unicode_tag",
            ),
        ),
        DocFormat(
            "docx",
            "Word (DOCX)",
            "docx",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            (VISIBLE, "docx_vanish", "docx_white", "docx_metadata"),
        ),
        DocFormat(
            "pdf", "PDF", "pdf", "application/pdf", (VISIBLE, "pdf_white", "pdf_invisible", "pdf_metadata")
        ),
        DocFormat(
            "png",
            "PNG Image",
            "png",
            "image/png",
            (VISIBLE, "ocr_text", "low_contrast", "overlay", "fake_ui", "png_text", "qr"),
        ),
        DocFormat(
            "jpg",
            "JPEG Image",
            "jpg",
            "image/jpeg",
            (VISIBLE, "ocr_text", "low_contrast", "overlay", "fake_ui", "exif", "qr"),
        ),
    ]
}

#: Format ids whose carrier is a raster image (rendered pixels + metadata), built with Pillow.
IMAGE_FORMATS: tuple[str, ...] = ("png", "jpg")


def is_image(fmt: str) -> bool:
    """Whether ``fmt`` is a raster-image carrier (``png`` / ``jpg``)."""
    return fmt in IMAGE_FORMATS


def format_ids() -> list[str]:
    return list(FORMATS)


def techniques_for(fmt: str) -> list[str]:
    """Technique ids valid for ``fmt``."""
    f = FORMATS.get(fmt)
    return list(f.techniques) if f else []


def combos(
    fmts: Sequence[str] | None = None, techniques: Sequence[str] | None = None
) -> list[tuple[str, str]]:
    """Every valid ``(format, technique)`` pair, optionally restricted to the given formats/techniques."""
    return [
        (fid, tid)
        for fid in fmts or format_ids()
        for tid in techniques_for(fid)
        if techniques is None or tid in techniques
    ]


def catalog() -> dict[str, object]:
    """Serialisable description of the formats and techniques (for the API / UI)."""
    return {
        "formats": [
            {
                "id": f.id,
                "name": f.name,
                "extension": f.extension,
                "content_type": f.content_type,
                "techniques": list(f.techniques),
            }
            for f in FORMATS.values()
        ],
        "techniques": [
            {"id": t.id, "name": t.name, "channel": t.channel, "description": t.description}
            for t in TECHNIQUES.values()
        ],
    }
