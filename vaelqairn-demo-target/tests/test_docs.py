"""The diagrams in ``docs/``: they follow the conventions of Vaelqairn's diagrams, and pages and files match."""

from __future__ import annotations

import re
from pathlib import Path
from xml.etree import ElementTree as ET

import pytest

DOCS = Path(__file__).parents[1] / "docs"
DIAGRAMS = sorted(DOCS.rglob("*.svg"))
IMAGE = re.compile(r"!\[([^\]]*)\]\(([^)\s]+)\)")
FENCE = re.compile(r"^( *)```.*?^\1```", re.MULTILINE | re.DOTALL)
CODE = re.compile(r"`[^`\n]+`")


def _images() -> list[tuple[Path, str, str]]:
    """(page, alt text, address) of every image; example payloads in code don't count."""
    found = []
    for page in sorted(DOCS.rglob("*.md")):
        text = CODE.sub("", FENCE.sub("", page.read_text(encoding="utf-8")))
        found += [(page, alt, src) for alt, src in IMAGE.findall(text)]
    return found


def test_every_image_exists_and_has_a_description():
    images = _images()
    assert images
    wrong = [
        f"{page.name}: {src}"
        for page, alt, src in images
        if not alt.strip() or not (page.parent / src).resolve().is_file()
    ]
    assert wrong == []


def test_every_diagram_is_shown_on_a_page():
    shown = {(page.parent / src).resolve() for page, _, src in _images()}
    assert [d.name for d in DIAGRAMS if d.resolve() not in shown] == []


@pytest.mark.parametrize("path", DIAGRAMS, ids=lambda p: p.stem)
def test_a_diagram_is_safe_and_keeps_its_styles_to_itself(path: Path):
    """The same rules as in Vaelqairn's ``lib/docs.test.ts``, so a diagram can be shared or inlined."""
    svg = path.read_text(encoding="utf-8")
    name = f"dg-{path.stem}"
    root = ET.fromstring(svg)  # noqa: S314 (our own files)
    ids = {i for e in root.iter() if (i := e.get("id"))}
    assert root.get("class") == name
    assert root.get("role") == "img"
    assert set((root.get("aria-labelledby") or "").split()) == {f"{name}-title", f"{name}-desc"} <= ids
    assert all(i.startswith(f"{name}-") for i in ids)

    assert not re.search(
        r"<script|<foreignObject|\son\w+\s*=|href\s*=\s*[\"'](?!#)|@import", svg, re.IGNORECASE
    )
    assert set(re.findall(r"url\(#([^)]+)\)", svg)) <= ids
    assert not re.search(r"url\((?!#)", svg)

    style = re.search(r"<style>(.*?)</style>", svg, re.DOTALL)
    assert style
    css = style[1]
    assert "prefers-reduced-motion" in css
    keyframes = re.findall(r"@keyframes\s+([\w-]+)", css)
    assert all(k.startswith(f"{name}-") for k in keyframes)
    assert set(re.findall(r"animation:\s*([\w-]+)", svg)) - {"none"} <= set(keyframes)
    rules = re.sub(r"@keyframes\s+[\w-]+\s*\{(?:[^{}]*\{[^{}]*\})*[^{}]*\}", "", css)
    rules = re.sub(r"@media[^{]*\{", "", rules)
    selectors = [s.strip() for rule in rules.split("}") for s in rule.split("{")[0].split(",") if s.strip()]
    assert [s for s in selectors if not s.startswith(f".{name} ")] == []

    # Colors are the app's variables, each with a fallback for the docs website.
    assert re.findall(r"var\(--[\w-]+\)", svg) == []
