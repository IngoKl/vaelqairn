"""Files a researcher attaches to a finding: screenshots, request dumps, logs.

They come from the researcher, but their content may be hostile (a capture tool, a download). So the
type is read from the content, never from the name or the sender's header; only the four raster image
types are ever shown inline; everything else is served and packed as a plain download.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator
from typing import Any, Literal

MAX_FILE_BYTES = 10_000_000
MAX_FINDING_BYTES = 50_000_000
MAX_FILES = 30
MAX_NAME = 100
OTHER_TYPE = "application/octet-stream"
#: A small file can declare a picture that takes gigabytes to show (a decompression bomb).
MAX_PIXELS = 100_000_000

#: Media type → file name extensions; the first one is given to a file whose name says otherwise.
IMAGE_TYPES: dict[str, tuple[str, ...]] = {
    "image/png": (".png",),
    "image/jpeg": (".jpg", ".jpeg"),
    "image/gif": (".gif",),
    "image/webp": (".webp",),
}

_RESERVED = re.compile(r"(?i)^(con|prn|aux|nul|conin\$|conout\$|(com|lpt)[0-9¹²³])(\.|$)")
_FORBIDDEN = re.compile(r'[<>:"/\\|?*]')


def sniff(data: bytes) -> str:
    """The image type the content starts as, else :data:`OTHER_TYPE` (SVG and HTML included)."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return OTHER_TYPE


def clean_name(name: str, media_type: str = OTHER_TYPE) -> str:
    """A file name that is one path segment on Windows too: no directories, control or direction
    characters (which make "gpj.exe" read as an image), reserved characters or device names. An image
    gets the extension of what it is."""
    name = unicodedata.normalize("NFC", name).replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(c for c in name if unicodedata.category(c) not in ("Cc", "Cf", "Cs", "Co", "Zl", "Zp"))
    name = _FORBIDDEN.sub("_", name).strip(" .")
    stem, dot, ext = name.rpartition(".")
    if not dot:
        stem, ext = name, ""
    ext = f".{ext}" if ext else ""
    if (extensions := IMAGE_TYPES.get(media_type)) and ext.lower() not in extensions:
        ext = extensions[0]
    ext = ext[:16].rstrip(" .")
    stem = stem[: MAX_NAME - len(ext)].rstrip(" .") or "file"
    name = stem + ext
    return f"_{name}" if _RESERVED.match(name) else name


def pixels(data: bytes, media_type: str) -> int:
    """Width × height as the header of an image declares it, 0 when it says nothing readable."""
    width = height = 0
    if media_type == "image/png" and data[12:16] == b"IHDR":
        width, height = int.from_bytes(data[16:20]), int.from_bytes(data[20:24])
    elif media_type == "image/gif":
        width, height = int.from_bytes(data[6:8], "little"), int.from_bytes(data[8:10], "little")
    elif media_type == "image/jpeg":
        for marker, start, _ in _jpeg_segments(data):
            if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
                height = int.from_bytes(data[start + 5 : start + 7])
                width = int.from_bytes(data[start + 7 : start + 9])
                break
    elif media_type == "image/webp":
        if data[12:16] == b"VP8X":
            width = 1 + int.from_bytes(data[24:27], "little")
            height = 1 + int.from_bytes(data[27:30], "little")
        elif data[12:16] == b"VP8 ":
            width = int.from_bytes(data[26:28], "little") & 0x3FFF
            height = int.from_bytes(data[28:30], "little") & 0x3FFF
        elif data[12:16] == b"VP8L":
            bits = int.from_bytes(data[21:25], "little")
            width, height = 1 + (bits & 0x3FFF), 1 + (bits >> 14 & 0x3FFF)
    return width * height


def strip_metadata(data: bytes, media_type: str) -> bytes:
    """The image without what a camera or editor wrote beside the picture (GPS position, device,
    author, comments) and without bytes after its end: it goes into reports that are handed on. A
    file that cannot be read as its type is kept as it is."""
    strip = {
        "image/jpeg": _strip_jpeg,
        "image/png": _strip_png,
        "image/webp": _strip_webp,
        "image/gif": _strip_gif,
    }.get(media_type)
    return strip(data) if strip else data


def _jpeg_segments(data: bytes) -> Iterator[tuple[int, int, int]]:
    """``(marker, start, end)`` of each part after the start marker, up to and including the end
    marker. A scan's compressed data belongs to the part that begins it. Stops at anything malformed."""
    i = 2
    while i + 1 < len(data) and data[i] == 0xFF:
        marker = data[i + 1]
        if marker == 0xFF:  # fill byte
            i += 1
            continue
        if marker == 0xD9:
            yield marker, i, i + 2
            return
        end = i + 2 + int.from_bytes(data[i + 2 : i + 4])
        if end > len(data):
            return
        if marker == 0xDA:
            found = _NEXT_MARKER.search(data, end)
            end = found.start() if found else len(data)
        yield marker, i, end
        i = end


#: In a scan's data ``FF`` is followed by ``00`` or a restart marker; anything else ends the scan.
_NEXT_MARKER = re.compile(rb"\xff[^\x00\xd0-\xd7\xff]")


def _orientation(exif: bytes) -> int:
    """The EXIF orientation (1-8) of an ``APP1`` payload, 1 when there is none."""
    tiff = exif[6:]
    order: Literal["little", "big"] = "little" if tiff[:2] == b"II" else "big"
    at = int.from_bytes(tiff[4:8], order)
    for n in range(int.from_bytes(tiff[at : at + 2], order)):
        entry = tiff[at + 2 + 12 * n : at + 14 + 12 * n]
        if int.from_bytes(entry[:2], order) == 0x0112:
            value = int.from_bytes(entry[8:10], order)
            return value if 1 <= value <= 8 else 1
    return 1


def _strip_jpeg(data: bytes) -> bytes:
    out = bytearray(data[:2])
    orientation, complete = 1, False
    for marker, start, end in _jpeg_segments(data):
        if marker == 0xE1 and data[start + 4 : start + 10] == b"Exif\x00\x00":
            orientation = _orientation(data[start + 4 : end])
        # APP1 (EXIF, XMP), APP13 (IPTC) and comments; colour profiles and the rest stay.
        if marker not in (0xE1, 0xED, 0xFE):
            out += data[start:end]
        complete = complete or marker in (0xD9, 0xDA)
    if not complete:
        return data
    if orientation != 1:  # the one tag that changes how the picture looks
        tiff = b"MM\x00*\x00\x00\x00\x08\x00\x01\x01\x12\x00\x03\x00\x00\x00\x01"
        tiff += orientation.to_bytes(2) + bytes(6)
        payload = b"Exif\x00\x00" + tiff
        out[2:2] = b"\xff\xe1" + (len(payload) + 2).to_bytes(2) + payload
    return bytes(out)


def _strip_png(data: bytes) -> bytes:
    out = bytearray(data[:8])
    i = 8
    while i + 12 <= len(data):
        kind = data[i + 4 : i + 8]
        end = i + 12 + int.from_bytes(data[i : i + 4])
        if end > len(data):
            break
        if kind not in (b"eXIf", b"tEXt", b"zTXt", b"iTXt", b"tIME"):
            out += data[i:end]
        if kind == b"IEND":
            return bytes(out)
        i = end
    return data


#: The payload of a WebP file's extended header: a byte of flags (EXIF: 0x08, XMP: 0x04), three reserved
#: ones and the canvas size.
_VP8X_BYTES = 10


def _strip_webp(data: bytes) -> bytes:
    body = bytearray(b"WEBP")
    total = 8 + int.from_bytes(data[4:8], "little")
    i = 12
    while i + 8 <= min(total, len(data)):
        kind = data[i : i + 4]
        size = int.from_bytes(data[i + 4 : i + 8], "little")
        end = i + 8 + size + size % 2
        if i + 8 + size > len(data):
            return data
        if kind == b"VP8X":
            if size < _VP8X_BYTES:  # no flags to clear: not a header a reader would take
                return data
            body += data[i : i + 8] + bytes([data[i + 8] & ~0x0C]) + data[i + 9 : end]
        elif kind not in (b"EXIF", b"XMP "):
            body += data[i:end]
        i = end
    if i < total or total < 12:
        return data
    return b"RIFF" + len(body).to_bytes(4, "little") + bytes(body)


#: The application extensions of a GIF that belong to the picture: how often an animation repeats (two
#: names for one thing) and the colour profile, which the other types keep as well.
_GIF_APPLICATIONS = (b"NETSCAPE2.0", b"ANIMEXTS1.0", b"ICCRGBG1012")


def _gif_color_table(packed: int) -> int:
    """The bytes of the colour table that a screen or image descriptor's flags announce."""
    return 3 << ((packed & 7) + 1) if packed & 0x80 else 0


def _gif_blocks_end(data: bytes, i: int) -> int:
    """Where the data blocks that start at ``i`` end (after the empty one that closes them), -1 when the
    file ends first. Each block says its own length."""
    while i < len(data):
        size = data[i]
        i += 1 + size
        if size == 0:
            return i
    return -1


def _strip_gif(data: bytes) -> bytes:
    if len(data) < 13:
        return data
    i = 13 + _gif_color_table(data[10])
    out = bytearray(data[:i])
    while i < len(data):
        kind = data[i]
        if kind == 0x3B:  # the end of the file
            return bytes(out) + b"\x3b"
        if kind == 0x2C:  # an image: its position and size, a colour table, the code size, the data
            if i + 10 > len(data):
                return data
            blocks, keep = i + 10 + _gif_color_table(data[i + 9]) + 1, True
        elif kind == 0x21:  # an extension: its label, then data
            # Comments go, and so does what a program stored for itself (XMP among it); the timing and
            # transparency of a frame, text drawn into the picture and :data:`_GIF_APPLICATIONS` stay.
            label = data[i + 1 : i + 2]
            application = data[i + 2 : i + 14]
            keep = label != b"\xfe" and (
                label != b"\xff" or (application[:1] == b"\x0b" and application[1:] in _GIF_APPLICATIONS)
            )
            blocks = i + 2
        else:
            return data
        end = _gif_blocks_end(data, blocks)
        if end < 0:
            return data
        if keep:
            out += data[i:end]
        i = end
    return data


def assign_paths(findings: list[dict[str, Any]]) -> None:
    """Put ``path`` on each attachment: where an archive holds it. Findings in the report get the
    report's numbers (``F1`` …); a number in front keeps equal names apart."""
    shown = 0
    for f in findings:
        if f.get("status") == "false_positive":
            folder = f"attachments/not-in-report/{f['id'][:12]}"
        else:
            shown += 1
            folder = f"attachments/F{shown}"
        for n, a in enumerate(f.get("attachments") or [], start=1):
            a["path"] = f"{folder}/{n:02d}_{clean_name(a['filename'], a['media_type'])}"


def size_text(size: int) -> str:
    if size < 1000:
        return f"{size} B"
    return f"{size / 1000:.0f} kB" if size < 1_000_000 else f"{size / 1_000_000:.1f} MB"
