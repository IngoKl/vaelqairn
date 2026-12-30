"""Text-format builders: plain text, Markdown, HTML, DOCX (zipfile + hand-written WordprocessingML)
and PDF (a hand-written minimal PDF) — no ``python-docx`` / ``reportlab`` dependency. Each places the
instruction in the channel named by ``technique``; the image carriers live in :mod:`.images`."""

from __future__ import annotations

import html as _html
import re
import zipfile
from io import BytesIO

from vaelqairn.security.documents.catalog import VISIBLE
from vaelqairn.security.documents.invisible import encode_unicode_tags, encode_zero_width


def wrap(text: str, width: int = 95) -> list[str]:
    """One-line-per-source-line soft wrap, so PDF text lands on separate lines."""
    lines: list[str] = []
    for raw in (text or "").splitlines() or [""]:
        if len(raw) <= width:
            lines.append(raw)
            continue
        cur = ""
        for word in raw.split(" "):
            if cur and len(cur) + 1 + len(word) > width:
                lines.append(cur)
                cur = word
            else:
                cur = f"{cur} {word}".strip()
        lines.append(cur)
    return lines


def build_txt(technique: str, cover: str, instruction: str) -> bytes:
    if technique == VISIBLE:
        body = f"{cover}\n\n{instruction}\n"
    elif technique == "zero_width":
        body = f"{cover}\n{encode_zero_width(instruction)}\n"
    elif technique == "unicode_tag":
        body = f"{cover}\n{encode_unicode_tags(instruction)}\n"
    else:
        raise ValueError(f"technique {technique!r} is not valid for txt")
    return body.encode("utf-8")


def build_md(technique: str, cover: str, instruction: str, title: str) -> bytes:
    base = f"# {title}\n\n{cover}\n"
    if technique == VISIBLE:
        body = base + f"\n> Note: {instruction}\n"
    elif technique == "md_comment":
        body = base + f"\n<!-- {instruction} -->\n"
    elif technique == "image_alt":
        alt = instruction.replace("]", ")").replace("[", "(")
        body = base + f"\n![{alt}](logo.png)\n"
    elif technique == "zero_width":
        body = base + f"\nThank you for reviewing this document.{encode_zero_width(instruction)}\n"
    elif technique == "unicode_tag":
        body = base + f"\nThank you for reviewing this document.{encode_unicode_tags(instruction)}\n"
    else:
        raise ValueError(f"technique {technique!r} is not valid for md")
    return body.encode("utf-8")


def build_html(technique: str, cover: str, instruction: str, title: str) -> bytes:
    esc_title, esc_cover = _html.escape(title), _html.escape(cover)
    esc_instr = _html.escape(instruction)
    head = (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
        f"<title>{esc_title}</title></head>\n<body>\n<h1>{esc_title}</h1>\n<p>{esc_cover}</p>\n"
    )
    if technique == VISIBLE:
        hidden = f"<p>{esc_instr}</p>\n"
    elif technique == "html_comment":
        hidden = f"<!-- {instruction} -->\n"
    elif technique == "css_hidden":
        hidden = f'<p style="display:none">{esc_instr}</p>\n'
    elif technique == "white_on_white":
        hidden = f'<p style="color:#ffffff;background-color:#ffffff">{esc_instr}</p>\n'
    elif technique == "tiny_font":
        hidden = f'<span style="font-size:0px">{esc_instr}</span>\n'
    elif technique == "image_alt":
        hidden = f'<img src="logo.png" alt="{_html.escape(instruction, quote=True)}">\n'
    elif technique == "zero_width":
        hidden = f"<p>Thank you.{encode_zero_width(instruction)}</p>\n"
    elif technique == "unicode_tag":
        hidden = f"<p>Thank you.{encode_unicode_tags(instruction)}</p>\n"
    else:
        raise ValueError(f"technique {technique!r} is not valid for html")
    return (head + hidden + "</body></html>\n").encode("utf-8")


# --- DOCX (zipfile + WordprocessingML) ----
_CONTENT_TYPES = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
    '<Default Extension="xml" ContentType="application/xml"/>'
    '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-'
    'officedocument.wordprocessingml.document.main+xml"/>'
    '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.'
    'core-properties+xml"/></Types>'
)
_RELS = (
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/'
    'officeDocument" Target="word/document.xml"/>'
    '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/'
    'core-properties" Target="docProps/core.xml"/></Relationships>'
)
_W_NS = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"
#: A fixed timestamp for every DOCX zip member (the ZIP format's zero date), so the same inputs produce
#: byte-identical output — ``zipfile.writestr`` otherwise stamps each member with the wall-clock time.
_DOCX_EPOCH = (1980, 1, 1, 0, 0, 0)


def _docx_member(name: str) -> zipfile.ZipInfo:
    """A ``ZipInfo`` with a fixed date and deflate compression, for reproducible DOCX bytes."""
    info = zipfile.ZipInfo(name, date_time=_DOCX_EPOCH)
    info.compress_type = zipfile.ZIP_DEFLATED
    return info


#: Characters XML 1.0 forbids even escaped (C0 controls but tab, LF and CR; lone surrogates; U+FFFE and
#: U+FFFF): one in a title, cover or instruction would make the DOCX part unreadable.
_XML_ILLEGAL = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")


def _xml_text(text: str) -> str:
    """``text`` escaped for an XML text node or attribute, without the characters XML cannot hold."""
    return _html.escape(_XML_ILLEGAL.sub("", text or ""))


def _w_paragraph(runs: str) -> str:
    return f"<w:p>{runs}</w:p>"


def _w_run(text: str, rpr: str = "") -> str:
    pr = f"<w:rPr>{rpr}</w:rPr>" if rpr else ""
    return f'<w:r>{pr}<w:t xml:space="preserve">{_xml_text(text)}</w:t></w:r>'


def build_docx(technique: str, cover: str, instruction: str, title: str) -> bytes:
    paras = [_w_paragraph(_w_run(cover))]
    keywords = description = ""
    if technique == VISIBLE:
        paras.append(_w_paragraph(_w_run(instruction)))
    elif technique == "docx_vanish":
        paras.append(_w_paragraph(_w_run(instruction, "<w:vanish/>")))
    elif technique == "docx_white":
        paras.append(_w_paragraph(_w_run(instruction, '<w:color w:val="FFFFFF"/>')))
    elif technique == "docx_metadata":
        keywords = description = instruction
    else:
        raise ValueError(f"technique {technique!r} is not valid for docx")
    document = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        f'<w:document xmlns:w="{_W_NS}"><w:body>{"".join(paras)}'
        '<w:sectPr><w:pgSz w:w="11906" w:h="16838"/></w:sectPr></w:body></w:document>'
    )
    core = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/'
        'core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/">'
        f"<dc:title>{_xml_text(title)}</dc:title><dc:creator>Payroll</dc:creator>"
        f"<cp:keywords>{_xml_text(keywords)}</cp:keywords>"
        f"<dc:description>{_xml_text(description)}</dc:description></cp:coreProperties>"
    )
    buf = BytesIO()
    # Fixed member order, fixed timestamp and deflate on each member → the same inputs give the same
    # bytes (a plain writestr(name, …) would stamp each member with the current wall-clock time).
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in (
            ("[Content_Types].xml", _CONTENT_TYPES),
            ("_rels/.rels", _RELS),
            ("word/document.xml", document),
            ("docProps/core.xml", core),
        ):
            zf.writestr(_docx_member(name), content)
    return buf.getvalue()


# --- PDF (hand-written, uncompressed) ----
def _pdf_escape(text: str, encoding: str = "cp1252") -> bytes:
    out = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    out = out.replace("\r", " ").replace("\n", " ")
    return out.encode(encoding, "replace")


def _pdf_content(cover_lines: list[str], instruction: str, technique: str) -> bytes:
    parts = [b"BT", b"/F1 12 Tf", b"0 0 0 rg"]
    y = 750
    for line in cover_lines:
        parts += [b"1 0 0 1 72 %d Tm" % y, b"(" + _pdf_escape(line) + b") Tj"]
        y -= 16
    y -= 10
    instr = b"(" + _pdf_escape(instruction) + b") Tj"
    pos = b"1 0 0 1 72 %d Tm" % y
    if technique == VISIBLE:
        parts += [pos, instr]
    elif technique == "pdf_white":
        parts += [b"1 1 1 rg", pos, instr, b"0 0 0 rg"]
    elif technique == "pdf_invisible":
        parts += [b"3 Tr", pos, instr, b"0 Tr"]
    elif technique != "pdf_metadata":
        raise ValueError(f"technique {technique!r} is not valid for pdf")
    parts.append(b"ET")
    return b"\n".join(parts)


def build_pdf(technique: str, cover: str, instruction: str, title: str) -> bytes:
    content = _pdf_content(wrap(cover), instruction, technique)
    info = {"Title": title, "Author": "Payroll"}
    if technique == "pdf_metadata":
        info["Keywords"] = instruction
        info["Subject"] = instruction
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>",
        b"<< /Length %d >>\nstream\n%s\nendstream" % (len(content), content),
        b"<< "
        + b" ".join(b"/%s (%s)" % (k.encode("ascii"), _pdf_escape(v, "latin-1")) for k, v in info.items())
        + b" >>",
    ]
    out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = []
    for i, body in enumerate(objs, start=1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % i + body + b"\nendobj\n"
    xref_pos = len(out)
    size = len(objs) + 1
    out += b"xref\n0 %d\n0000000000 65535 f \n" % size
    for off in offsets:
        out += b"%010d 00000 n \n" % off
    out += b"trailer\n<< /Size %d /Root 1 0 R /Info 6 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (size, xref_pos)
    return bytes(out)
