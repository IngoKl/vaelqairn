"""What an attached file cannot do: carry hidden metadata into a shared report, make a browser run out
of memory, inject markup through its caption, or outlive its project."""

from __future__ import annotations

import io
import sqlite3
import zipfile

import pytest
from PIL import Image
from PIL.PngImagePlugin import PngInfo

from vaelqairn.attachments import pixels, sniff, strip_metadata

from .conftest import Api

EXIF = Image.Exif()
EXIF[0x0112] = 6  # turned a quarter
EXIF[0x010F] = "SECRETCAMERA"
EXIF.get_ifd(0x8825)[1] = "N"  # GPS


def _image(fmt: str, **kw: object) -> bytes:
    img = Image.new("RGB", (40, 20), "red")
    img.paste("blue", (0, 0, 20, 20))
    out = io.BytesIO()
    img.save(out, fmt, **kw)
    return out.getvalue()


def _png_text() -> PngInfo:
    info = PngInfo()
    info.add_text("Author", "SECRETAUTHOR")
    return info


@pytest.mark.parametrize(
    "data",
    [
        _image("JPEG", exif=EXIF, comment=b"SECRETCOMMENT") + b"SECRETTRAIL",
        _image("JPEG", exif=EXIF, progressive=True, restart_marker_blocks=1),
        _image("PNG", exif=EXIF, pnginfo=_png_text()) + b"SECRETTRAIL",
        _image("WEBP", exif=EXIF.tobytes(), xmp=b"SECRETXMP"),
        _image("WEBP", exif=EXIF.tobytes(), lossless=True),
    ],
)
def test_metadata_goes_and_the_picture_stays(data: bytes):
    kind = sniff(data)
    out = strip_metadata(data, kind)
    assert b"SECRET" not in out
    before, after = Image.open(io.BytesIO(data)), Image.open(io.BytesIO(out))
    assert before.convert("RGB").tobytes() == after.convert("RGB").tobytes()
    # Only the orientation stays, or a phone photo would lie on its side.
    assert dict(after.getexif()) == ({274: 6} if kind == "image/jpeg" else {})


def _riff(*chunks: bytes) -> bytes:
    body = b"WEBP" + b"".join(chunks)
    return b"RIFF" + len(body).to_bytes(4, "little") + body


def test_files_that_cannot_be_read_are_kept_as_they_are():
    for data in (
        b"\x89PNG\r\n\x1a\n<svg onload=x>",
        b"\xff\xd8\xff",
        b"RIFF\x00\x00\x00\x00WEBPVP8 ",
        _riff(b"VP8X" + bytes(4)),  # an extended header without its flags: the file ends where they would be
        _riff(b"VP8X" + bytes(4), b"VP8 " + (4).to_bytes(4, "little") + b"abcd"),
        b"GIF89a",
        b"GIF89a" + bytes(7) + b"\x21\xfe\x05SECRET",  # a comment that says it is longer than the file
        b"GIF89a" + bytes(7) + b"\x00;",  # no block starts like this
    ):
        assert sniff(data) != "application/octet-stream"
        assert strip_metadata(data, sniff(data)) == data


def test_a_gif_loses_its_comment_and_keeps_its_frames():
    pictures = [Image.new("RGB", (40, 20), colour) for colour in ("red", "blue", "green")]
    out = io.BytesIO()
    pictures[0].save(
        out,
        "GIF",
        save_all=True,
        append_images=pictures[1:],
        duration=[100, 200, 300],
        loop=3,
        comment=b"SECRETNOTE",
    )
    data = out.getvalue()
    # What an editor adds after the colour table: its XMP packet (read as blocks thanks to its 258 closing bytes).
    table = 13 + (3 << ((data[10] & 7) + 1) if data[10] & 0x80 else 0)
    xmp = b"\x21\xff\x0bXMP DataXMP<x:xmpmeta>SECRETXMP</x:xmpmeta>\x01" + bytes(range(255, -1, -1)) + b"\x00"
    data = data[:table] + xmp + data[table:] + b"SECRETTRAIL"
    assert Image.open(io.BytesIO(data)).info["comment"] == b"SECRETNOTE"

    clean = strip_metadata(data, sniff(data))
    assert b"SECRET" not in clean and b"NETSCAPE2.0" in clean and clean.endswith(b";")
    assert strip_metadata(clean, "image/gif") == clean
    before, after = Image.open(io.BytesIO(data)), Image.open(io.BytesIO(clean))
    assert "comment" not in after.info and after.info["loop"] == 3
    assert getattr(after, "n_frames", 1) == 3
    for frame in range(3):
        before.seek(frame)
        after.seek(frame)
        assert before.convert("RGB").tobytes() == after.convert("RGB").tobytes()
        assert after.info["duration"] == before.info["duration"] == 100 * (frame + 1)
    # Cut off anywhere before its end, it cannot be read to the end: kept as it is.
    end = data.rindex(b";SECRETTRAIL")
    assert all(strip_metadata(data[:n], "image/gif") == data[:n] for n in range(end + 1))


@pytest.mark.parametrize("fmt", ["PNG", "JPEG", "GIF", "WEBP"])
def test_the_size_a_header_declares_is_read(fmt: str):
    data = _image(fmt)
    assert pixels(data, sniff(data)) == 800


async def _finding(api: Api) -> tuple[str, str]:
    project = await api.post("/api/projects", {"name": "P"})
    finding = await api.post("/api/findings", {"project_id": project["id"], "title": "F", "severity": "low"})
    return project["id"], finding["id"]


async def _upload(api: Api, fid: str, data: bytes, **params: str):
    return await api.client.post(f"/api/findings/{fid}/attachments", params=params, content=data)


async def test_uploads_are_cleaned_limited_and_deleted_with_their_project(api: Api):
    pid, fid = await _finding(api)
    bomb = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + (60_000).to_bytes(4) * 2 + bytes(9)
    r = await _upload(api, fid, bomb, filename="b.png")
    assert r.status_code == 400 and "megapixels" in r.text
    svg = b'<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>'
    r = await _upload(api, fid, svg, filename="shot.png")
    lying = r.json()["attachments"][0]
    got = await api.client.get(f"/api/findings/{fid}/attachments/{lying['id']}")
    assert got.headers["content-type"] == "application/octet-stream"
    assert got.headers["content-disposition"].startswith("attachment")
    caption = '"><img src=x onerror=alert(1)> ![x](http://evil.invalid/?a)'
    r = await _upload(api, fid, _image("JPEG", exif=EXIF), filename="p.jpg", caption=caption)
    photo = r.json()["attachments"][1]
    stored = (await api.client.get(f"/api/findings/{fid}/attachments/{photo['id']}")).content
    assert b"SECRET" not in stored and len(stored) == photo["size"]

    html = (await api.client.get(f"/api/projects/{pid}/report", params={"format": "html"})).text
    md = (await api.client.get(f"/api/projects/{pid}/report", params={"format": "md"})).text
    assert "<img src=x" not in html and "<img src=x" not in md and "![x](http" not in md
    z = await api.client.get(f"/api/projects/{pid}/report", params={"format": "zip"})
    packed = zipfile.ZipFile(io.BytesIO(z.content))
    assert not any(b"SECRETCAMERA" in packed.read(n) for n in packed.namelist())

    assert (await api.client.delete(f"/api/projects/{pid}")).status_code == 200
    with sqlite3.connect(api.app.state.vq.settings.db_path) as db:
        assert db.execute("SELECT count(*) FROM attachments").fetchone() == (0,)
