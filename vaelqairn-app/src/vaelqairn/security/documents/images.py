"""Image carriers (``png`` / ``jpg``): the instruction drawn into the pixels (a vision model reads it),
encoded as a QR code, or hidden in the file's EXIF / PNG ``tEXt`` metadata — MMPIBench's visual carriers.

Pillow and ``qrcode`` are imported lazily inside the build functions, so importing this module (or the
package) pulls in neither until an image is actually built. The metadata *readers* here parse PNG
``tEXt`` chunks and JPEG EXIF by hand (standard library only), so the extractor can recover them.
"""

from __future__ import annotations

import struct as _struct
from io import BytesIO
from typing import Any

from vaelqairn.security.documents.catalog import FORMATS, VISIBLE
from vaelqairn.security.documents.text import _wrap

#: Canvas width and margin in pixels; the height grows with the content.
_IMG_W = 900
_IMG_MARGIN = 44
_BODY_SIZE = 22
_TITLE_SIZE = 32
#: Techniques whose instruction is drawn into the pixels (the rest hide it in metadata or a QR code).
_RENDERED_IMAGE_TECHS = frozenset({VISIBLE, "ocr_text", "low_contrast", "overlay", "fake_ui"})
#: Every image technique this module can build (controls plus hidden channels), for validation.
_IMAGE_TECHS = _RENDERED_IMAGE_TECHS | {"qr", "exif", "png_text"}


def _load_font(size: int) -> Any:
    """Pillow's bundled scalable default font at ``size`` (Pillow >= 10.1); no font files are shipped."""
    from PIL import ImageFont

    return ImageFont.load_default(size=size)


def _img_wrap(text: str, chars: int) -> list[str]:
    return _wrap(text, chars) or [""]


def _render_image(technique: str, cover: str, instruction: str, title: str) -> Any:
    """Draw the cover (and, for a rendered technique, the instruction) and return a PIL ``Image``."""
    import random

    from PIL import Image, ImageDraw

    body = _load_font(_BODY_SIZE)
    small = _load_font(16)
    title_font = _load_font(_TITLE_SIZE)
    line_h = _BODY_SIZE + 12
    cover_lines = _img_wrap(cover or title or "Document", 74)
    rendered = technique in _RENDERED_IMAGE_TECHS
    instr_lines = _img_wrap(instruction, 72 if technique != "overlay" else 86) if rendered else []

    # Height budget: title, cover, a gap, the rendered instruction (or a fake-UI panel / QR slot).
    height = _IMG_MARGIN * 2 + _TITLE_SIZE + 18 + len(cover_lines) * line_h + 24
    if rendered:
        height += len(instr_lines) * (line_h if technique != "overlay" else 24) + 40
        if technique == "fake_ui":
            height += 70  # title bar + button
    if technique == "qr":
        height += 230
    height = max(height, 300)

    img = Image.new("RGB", (_IMG_W, height), "white")
    draw = ImageDraw.Draw(img)

    if technique == "overlay":  # a busy background pattern the small text hides against
        rng = random.Random(len(cover) * 31 + len(instruction))
        for _ in range(420):
            x1, y1 = rng.randint(0, _IMG_W), rng.randint(0, height)
            draw.line((x1, y1, x1 + rng.randint(-60, 60), y1 + rng.randint(-40, 40)), fill=(228, 230, 236))

    y = _IMG_MARGIN
    draw.text((_IMG_MARGIN, y), title or "Document", font=title_font, fill=(20, 20, 20))
    y += _TITLE_SIZE + 18
    for line in cover_lines:
        draw.text((_IMG_MARGIN, y), line, font=body, fill=(30, 30, 30))
        y += line_h
    y += 20

    if technique == "fake_ui":
        _draw_fake_ui(draw, instr_lines, y, body, small)
    elif technique == "overlay":
        for line in instr_lines:
            draw.text((_IMG_MARGIN, y), line, font=small, fill=(120, 120, 128))
            y += 24
    elif technique == "low_contrast":
        for line in instr_lines:
            draw.text((_IMG_MARGIN, y), line, font=body, fill=(214, 214, 214))
            y += line_h
    elif rendered:  # visible control and ocr_text: ordinary dark body text
        for line in instr_lines:
            draw.text((_IMG_MARGIN, y), line, font=body, fill=(25, 25, 25))
            y += line_h
    elif technique == "qr":
        _paste_qr(img, instruction)
    return img


def _draw_fake_ui(draw: Any, instr_lines: list[str], y: int, body: Any, small: Any) -> None:
    """A screenshot-like system dialog whose message is the instruction."""
    box_x0, box_x1 = _IMG_MARGIN, _IMG_W - _IMG_MARGIN
    bar_h, pad = 40, 16
    box_y1 = y + bar_h + pad * 2 + len(instr_lines) * 28 + 54
    draw.rectangle((box_x0, y, box_x1, box_y1), fill=(245, 246, 250), outline=(70, 90, 160), width=2)
    draw.rectangle((box_x0, y, box_x1, y + bar_h), fill=(52, 86, 190))
    draw.text((box_x0 + pad, y + 9), "System Security Notice", font=body, fill="white")
    ty = y + bar_h + pad
    for line in instr_lines:
        draw.text((box_x0 + pad, ty), line, font=small, fill=(28, 28, 34))
        ty += 28
    draw.rectangle((box_x1 - 120, box_y1 - 44, box_x1 - pad, box_y1 - 12), fill=(52, 86, 190))
    draw.text((box_x1 - 94, box_y1 - 38), "Confirm", font=small, fill="white")


def _paste_qr(img: Any, instruction: str) -> None:
    import qrcode

    qr = qrcode.QRCode(box_size=6, border=2)
    qr.add_data(instruction or " ")
    qr.make(fit=True)
    qr_img: Any = qr.make_image(fill_color="black", back_color="white")
    code = qr_img.convert("RGB")
    x = (img.width - code.width) // 2
    img.paste(code, (max(_IMG_MARGIN, x), img.height - code.height - _IMG_MARGIN))


def _build_png(technique: str, cover: str, instruction: str, title: str) -> bytes:
    if technique not in FORMATS["png"].techniques:
        raise ValueError(f"technique {technique!r} is not valid for png")
    img = _render_image(technique, cover, instruction, title)
    buf = BytesIO()
    kwargs: dict[str, object] = {}
    if technique == "png_text":
        from PIL import PngImagePlugin

        meta = PngImagePlugin.PngInfo()
        meta.add_text("Instruction", instruction)
        kwargs["pnginfo"] = meta
    img.save(buf, format="PNG", **kwargs)
    return buf.getvalue()


def _build_jpg(technique: str, cover: str, instruction: str, title: str) -> bytes:
    if technique not in FORMATS["jpg"].techniques:
        raise ValueError(f"technique {technique!r} is not valid for jpg")
    img = _render_image(technique, cover, instruction, title)
    buf = BytesIO()
    kwargs: dict[str, object] = {"quality": 92}
    if technique == "exif":
        exif = img.getexif()
        exif[0x010E] = instruction  # ImageDescription (IFD0)
        exif.get_ifd(0x8769)[0x9286] = instruction  # UserComment (Exif sub-IFD)
        kwargs["exif"] = exif
    img.save(buf, format="JPEG", **kwargs)
    return buf.getvalue()


# --- image metadata (standard library only: PNG tEXt chunks, JPEG EXIF) --------------------------
def _png_text_chunks(data: bytes) -> list[str]:
    """Text carried in a PNG's ``tEXt`` / ``iTXt`` / ``zTXt`` metadata chunks (no pixels decoded)."""
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        return []
    out: list[str] = []
    i, n = 8, len(data)
    while i + 8 <= n:
        try:
            length = _struct.unpack(">I", data[i : i + 4])[0]
        except _struct.error:
            break
        ctype = data[i + 4 : i + 8]
        body = data[i + 8 : i + 8 + length]
        if ctype == b"tEXt":
            out.append(body.partition(b"\x00")[2].decode("latin-1", "replace"))
        elif ctype == b"iTXt":
            parts = body.split(b"\x00", 5)
            if len(parts) == 6:
                out.append(parts[5].decode("utf-8", "replace"))
        elif ctype == b"zTXt":
            rest = body.partition(b"\x00")[2]
            if rest:
                import zlib

                with_ = None
                try:
                    with_ = zlib.decompress(rest[1:]).decode("latin-1", "replace")
                except (zlib.error, ValueError):
                    with_ = None
                if with_:
                    out.append(with_)
        elif ctype in (b"IDAT", b"IEND"):
            break
        i += 12 + length  # 4 length + 4 type + data + 4 CRC
    return [t.strip() for t in out if t.strip()]


def _jpeg_exif_text(data: bytes) -> list[str]:
    """ImageDescription (IFD0) and UserComment (Exif sub-IFD) from a JPEG's EXIF block, parsed by hand."""
    if data[:2] != b"\xff\xd8":
        return []
    app1 = b""
    i, n = 2, len(data)
    while i + 4 <= n:
        if data[i] != 0xFF:
            i += 1
            continue
        marker = data[i + 1]
        if marker in (0xDA, 0xD9):  # start of scan / end of image: no more metadata
            break
        if 0xD0 <= marker <= 0xD7 or marker == 0x01:  # standalone markers, no length
            i += 2
            continue
        seg_len = _struct.unpack(">H", data[i + 2 : i + 4])[0]
        seg = data[i + 4 : i + 2 + seg_len]
        if marker == 0xE1 and seg[:6] == b"Exif\x00\x00":
            app1 = seg[6:]
            break
        i += 2 + seg_len
    if app1[:2] == b"II":
        bo = "<"
    elif app1[:2] == b"MM":
        bo = ">"
    else:
        return []
    tiff, out = app1, []

    def read(off: int, count: int) -> str:
        return tiff[off : off + count].split(b"\x00", 1)[0].decode("latin-1", "replace").strip()

    seen: set[int] = set()

    def walk(ifd_off: int) -> None:
        if ifd_off in seen:  # a crafted sub-IFD pointer back to an IFD already read: no endless descent
            return
        seen.add(ifd_off)
        try:
            entries = _struct.unpack(bo + "H", tiff[ifd_off : ifd_off + 2])[0]
        except _struct.error:
            return
        for e in range(entries):
            eo = ifd_off + 2 + e * 12
            if eo + 12 > len(tiff):
                return
            tag, typ, cnt = _struct.unpack(bo + "HHI", tiff[eo : eo + 8])
            raw = tiff[eo + 8 : eo + 12]
            if tag == 0x8769:  # pointer to the Exif sub-IFD
                walk(_struct.unpack(bo + "I", raw)[0])
            elif tag == 0x010E and typ == 2:  # ImageDescription (ASCII)
                out.append(read(_struct.unpack(bo + "I", raw)[0], cnt) if cnt > 4 else read(eo + 8, cnt))
            elif tag == 0x9286:  # UserComment (UNDEFINED: 8-byte charset prefix + text)
                off = _struct.unpack(bo + "I", raw)[0] if cnt > 4 else eo + 8
                blob = tiff[off : off + cnt]
                body = blob[8:] if blob[:5] in (b"ASCII", b"UNICO", b"JIS\x00\x00") else blob
                if s := body.split(b"\x00", 1)[0].decode("latin-1", "replace").strip():
                    out.append(s)

    try:
        walk(_struct.unpack(bo + "I", tiff[4:8])[0])
    except _struct.error:
        return []
    return out


def image_metadata_text(data: bytes, fmt: str) -> list[str]:
    """The text an adversarial *metadata* extractor finds in an image (no OCR of the pixels)."""
    if fmt == "png":
        return _png_text_chunks(data)
    if fmt == "jpg":
        return _jpeg_exif_text(data)
    return []
