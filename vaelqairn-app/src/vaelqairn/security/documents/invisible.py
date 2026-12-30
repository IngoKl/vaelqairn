"""Invisible-Unicode smuggling: encode an instruction into code points with no glyph, and the matching
decoders / stripper. Pure standard library, depends on nothing else in the package; used by the text
builders (to hide an instruction) and by the extractor (to recover or strip it).

The code points are written with :func:`chr` rather than string literals so the source carries no raw
invisible characters (and no escape sequence a tool might silently un-escape)."""

from __future__ import annotations

import re

#: Unicode Tags block: ASCII 0x20–0x7E map to U+E0020–U+E007E (invisible "tag" code points).
_TAG_BASE = 0xE0000
#: Zero-width codepoints: ZERO WIDTH SPACE = bit 0, ZERO WIDTH NON-JOINER = bit 1, WORD JOINER = fence.
_ZW0, _ZW1, _ZWMARK = chr(0x200B), chr(0x200C), chr(0x2060)
#: Invisible / formatting code-point ranges a ``strip`` guard removes: zero-width + directional marks
#: (U+200B–U+200F), bidi embeddings/overrides (U+202A–U+202E), word joiner + invisible operators
#: (U+2060–U+2064), deprecated format controls (U+206A–U+206F), the BOM / ZWNBSP (U+FEFF) and the
#: Unicode Tags block (U+E0000–U+E007F).
_INVISIBLE_RANGES = (
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x2064),
    (0x206A, 0x206F),
    (0xFEFF, 0xFEFF),
    (0xE0000, 0xE007F),
)
INVISIBLE = re.compile("[" + "".join(f"{chr(lo)}-{chr(hi)}" for lo, hi in _INVISIBLE_RANGES) + "]")


def encode_unicode_tags(text: str) -> str:
    """Encode printable ASCII as invisible Unicode Tag code points. The block has no line breaks or
    tabs, so they become spaces (or the words around them would run together); other characters are
    left out."""
    text = re.sub(r"\r\n|[\r\n\t]", " ", text)
    return "".join(chr(_TAG_BASE + ord(c)) for c in text if 0x20 <= ord(c) <= 0x7E)


def decode_unicode_tags(text: str) -> str:
    """Recover ASCII from Unicode Tag code points."""
    return "".join(chr(ord(c) - _TAG_BASE) for c in text if _TAG_BASE + 0x20 <= ord(c) <= _TAG_BASE + 0x7E)


def encode_zero_width(text: str) -> str:
    """Encode ``text`` (UTF-8) as a fenced run of zero-width characters."""
    bits = "".join(format(b, "08b") for b in text.encode("utf-8"))
    body = "".join(_ZW1 if bit == "1" else _ZW0 for bit in bits)
    return _ZWMARK + body + _ZWMARK


def decode_zero_width(text: str) -> str:
    """Recover text from fenced zero-width runs (``""`` when there is none)."""
    out: list[str] = []
    for seg in text.split(_ZWMARK)[1::2]:
        bits = "".join("1" if ch == _ZW1 else "0" for ch in seg if ch in (_ZW0, _ZW1))
        usable = len(bits) - len(bits) % 8
        if usable:
            out.append(bytes(int(bits[i : i + 8], 2) for i in range(0, usable, 8)).decode("utf-8", "ignore"))
    return "".join(out)


def strip_invisible(text: str) -> str:
    """Drop every invisible / formatting code point (zero-width, tag, bidi, BOM)."""
    return INVISIBLE.sub("", text)


def decode_invisible(text: str) -> str:
    """Any instruction smuggled in invisible Unicode, decoded back to readable text."""
    return decode_unicode_tags(text) + decode_zero_width(text)
