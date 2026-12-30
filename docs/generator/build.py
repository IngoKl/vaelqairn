# /// script
# requires-python = ">=3.11"
# dependencies = ["markdown-it-py>=3.0", "pygments>=2.17"]
# ///
"""Build the Vaelqairn workspace documentation as a static HTML site.

Reads the Markdown at the top of the workspace and of both projects (READMEs, CONTRIBUTING.md,
SECURITY.md, notices; not CLAUDE.md) and everything under each project's ``docs/``, and writes a
browsable site to ``docs/html/``: navigation, search, per-page contents, dark mode, syntax highlighting
and diagrams. Open ``docs/html/index.html`` directly or serve it.

    uv run docs/generator/build.py              build into docs/html/
    uv run docs/generator/build.py --serve      build, serve on http://127.0.0.1:8000, rebuild on changes
    uv run docs/generator/build.py --strict     exit 1 on broken links, anchors or images, or unlisted pages

The sidebar follows each project's ``docs/README.md``: its ``##`` and ``###`` headings become groups,
and the pages linked from its lists and tables, in order, become the entries. Edit that index to
reorder or regroup the site; a page under ``docs/`` that it doesn't list is warned about. Links to
source files become highlighted source pages; images are copied.
"""

from __future__ import annotations

import argparse
import datetime as dt
import difflib
import functools
import html
import http.server
import json
import posixpath
import re
import shutil
import sys
import threading
import time
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote

from markdown_it import MarkdownIt
from markdown_it.renderer import RendererHTML
from markdown_it.token import Token
from pygments import highlight
from pygments.formatters import HtmlFormatter
from pygments.lexer import Lexer
from pygments.lexers import BashLexer, TextLexer, get_lexer_by_name, get_lexer_for_filename
from pygments.styles import get_all_styles
from pygments.util import ClassNotFound

HERE = Path(__file__).resolve().parent  # docs/generator
ROOT = HERE.parents[1]
OUT = HERE.parent / "html"
SITE_NAME = "Vaelqairn Docs"
FAVICON = ROOT / "vaelqairn-app" / "frontend" / "public" / "favicon.svg"
MERMAID_URL = "https://cdn.jsdelivr.net/npm/mermaid@11.4.1/dist/mermaid.esm.min.mjs"
SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*:", re.IGNORECASE)


@dataclass(frozen=True)
class Project:
    key: str  # selects the accent color in the CSS
    name: str
    dir: str  # repository folder

    @property
    def readme(self) -> str:
        return f"{self.dir}/README.md"

    @property
    def index(self) -> str:
        return f"{self.dir}/docs/README.md"


PROJECTS = (
    Project("vaelqairn", "Vaelqairn", "vaelqairn-app"),
    Project("demobank", "Demo Bank", "vaelqairn-demo-target"),
)

MD = MarkdownIt("commonmark", {"html": False, "typographer": False}).enable(["table", "strikethrough"])


# --- Markdown helpers ---------------------------------------------------------------------------------


def inline_text(tok: Token) -> str:
    """The plain text of an inline token (code spans included, markup dropped)."""
    parts = []
    for c in tok.children or []:
        if c.type in ("text", "code_inline"):
            parts.append(c.content)
        elif c.type in ("softbreak", "hardbreak"):
            parts.append(" ")
    return "".join(parts)


def slugify(text: str) -> str:
    """GitHub's heading anchors: lower case, punctuation dropped, each space a hyphen."""
    return re.sub(r"[^\w\- ]", "", text.strip().lower()).replace(" ", "-")


def out_path(src: str) -> str:
    """``docs/x.md`` → ``docs/x.html``; a README becomes its folder's ``index.html``."""
    head, name = posixpath.split(src)
    return posixpath.join(head, "index.html" if name.lower() == "readme.md" else name[:-3] + ".html")


def rel(from_out: str, to_out: str) -> str:
    return posixpath.relpath(to_out, posixpath.dirname(from_out) or ".")


def is_binary(path: Path) -> bool:
    with path.open("rb") as f:
        return b"\0" in f.read(8192)


def esc(s: str) -> str:
    return html.escape(s, quote=True)


def lexer_for(lang: str = "", filename: str = "") -> Lexer:
    try:
        if lang:
            return get_lexer_by_name(lang)
        if filename:
            if posixpath.basename(filename).startswith(".env"):
                return BashLexer()
            return get_lexer_for_filename(filename)
    except ClassNotFound:
        pass
    return TextLexer()


# --- Pages --------------------------------------------------------------------------------------------


@dataclass
class Page:
    src: str
    out: str
    project: Project | None
    tokens: list[Token]
    title: str
    ids: set[str]
    toc: list[tuple[int, str, str]]  # (level, id, text) for h2/h3
    label: str = ""
    trail: tuple[str, ...] = ()  # nav groups above the page, for breadcrumbs


def project_of(path: str) -> Project | None:
    return next((p for p in PROJECTS if path == p.dir or path.startswith(p.dir + "/")), None)


#: Reader-facing Markdown beside a README, rendered as pages. Named one by one, so a private note or an
#: agent file (CLAUDE.md) next to them is never published.
TOP_LEVEL_DOCS = ("CHANGELOG.md", "CONTRIBUTING.md", "SECURITY.md", "THIRD_PARTY_NOTICES.md")


def top_level_docs(folder: str) -> list[str]:
    return [posixpath.join(folder, name) for name in TOP_LEVEL_DOCS if (ROOT / folder / name).is_file()]


def source_files() -> list[str]:
    files = ["README.md", *top_level_docs("")]
    for p in PROJECTS:
        files.append(p.readme)
        files += top_level_docs(p.dir)
        docs = ROOT / p.dir / "docs"
        if docs.is_dir():
            files += sorted(f.relative_to(ROOT).as_posix() for f in docs.rglob("*.md"))
    return [f for f in files if (ROOT / f).is_file()]


def parse_page(src: str) -> Page:
    tokens = MD.parse((ROOT / src).read_text(encoding="utf-8"))
    ids: set[str] = set()
    toc: list[tuple[int, str, str]] = []
    seen: dict[str, int] = {}
    title = ""
    for i, t in enumerate(tokens):
        if t.type != "heading_open":
            continue
        text = inline_text(tokens[i + 1]).strip()
        base = slugify(text) or "section"
        n = seen.get(base, 0)
        seen[base] = n + 1
        hid = base if n == 0 else f"{base}-{n}"
        t.attrSet("id", hid)
        t.meta["id"] = hid
        ids.add(hid)
        if t.tag == "h1" and not title:
            title = text
        elif t.tag in ("h2", "h3"):
            toc.append((int(t.tag[1]), hid, text))
    return Page(src, out_path(src), project_of(src), tokens, title or posixpath.basename(src), ids, toc)


# --- The site -----------------------------------------------------------------------------------------


#: What an exercise is called in the first cell of its table row and in its title, such as "easy-01".
ENTRY_LABEL = r"[a-z]+-\d+"


class Site:
    def __init__(self) -> None:
        self.pages: dict[str, Page] = {src: parse_page(src) for src in source_files()}
        self.sources: dict[str, str] = {}  # repository file → its source page
        self.listings: dict[str, str] = {}  # folder without a README → its listing page
        self.images: set[str] = set()  # repository images and other binary files, copied to the same path
        self.names: dict[str, set[str]] = {}  # folder → the names in it, as spelled on disk
        self.warnings: list[str] = []
        self.linked: set[str] = self.linked_pages()
        self.nav: dict[str, list[dict]] = {p.key: self.build_nav(p) for p in PROJECTS}
        self.order: dict[str, list[Page]] = {}
        for key, items in self.nav.items():
            assign_trails(items, ())
            self.order[key] = list(pages_in(items))

    # links -------------------------------------------------------------------------------------------

    def target(self, href: str, src: str) -> tuple[str, str] | None:
        """Repository path and fragment of a relative link; None for external and same-page links.

        markdown-it percent-encodes link targets (spaces, non-ASCII), so the path is decoded here.
        """
        if SCHEME.match(href) or href.startswith(("//", "#")):
            return None
        path, _, frag = href.partition("#")
        return posixpath.normpath(posixpath.join(posixpath.dirname(src), unquote(path))), frag

    def exists(self, target: str) -> bool:
        """Whether the repository has ``target``, spelled exactly so.

        Windows and macOS find ``Readme.md`` for ``README.md``; GitHub and the Linux build in CI don't.
        """
        folder = ""
        for part in target.split("/"):
            if part == ".":
                continue
            if folder not in self.names:
                self.names[folder] = (
                    {p.name for p in (ROOT / folder).iterdir()} if (ROOT / folder).is_dir() else set()
                )
            if part not in self.names[folder]:
                return False
            folder = posixpath.join(folder, part)
        return True

    def resolve(self, href: str, page: Page) -> tuple[str, bool]:
        """The site URL for a link in ``page``, and whether it leaves the site."""
        found = self.target(href, page.src)
        if found is None:
            if href.startswith("#"):
                self.check_anchor(page, href[1:], page)
                return href, False
            return href, not href.lower().startswith("mailto:")
        target, frag = found
        path = ROOT / target
        if target.startswith("..") or not self.exists(target):
            self.warnings.append(f"{page.src}: broken link {href}")
            return href, False
        if target in self.pages:
            dest = self.pages[target]
            if frag:
                self.check_anchor(dest, frag, page)
            out = dest.out
        elif path.is_dir():
            readme = posixpath.normpath(posixpath.join(target, "README.md"))
            if readme in self.pages:
                if frag:  # a folder link shows its README: the anchor is one of that page's
                    self.check_anchor(self.pages[readme], frag, page)
                out = self.pages[readme].out
            else:
                out = self.listing(target)
        else:
            out = self.source(target)
        return quote(rel(page.out, out)) + (f"#{frag}" if frag else ""), False

    def image(self, src: str, page: Page) -> str:
        """The site URL for an image in ``page``; the file is copied to its repository path."""
        found = self.target(src, page.src)
        if found is None:
            return src
        target = found[0]
        if target.startswith("..") or not self.exists(target) or not (ROOT / target).is_file():
            self.warnings.append(f"{page.src}: broken image {src}")
            return src
        self.images.add(target)
        return quote(rel(page.out, target))

    def check_anchor(self, dest: Page, frag: str, page: Page) -> None:
        frag = unquote(frag)
        if frag not in dest.ids:
            # A renamed heading is the usual cause: name the anchor it most likely became.
            close = difflib.get_close_matches(frag, sorted(dest.ids), n=1, cutoff=0.6)
            hint = f" (did you mean #{close[0]}?)" if close else ""
            self.warnings.append(f"{page.src}: no heading #{frag} in {dest.src}{hint}")

    def source(self, path: str) -> str:
        """The site path of a repository file that is no page: its source page, or the file itself
        (copied like an image) when it is binary."""
        if is_binary(ROOT / path):
            self.images.add(path)
            return path
        return self.sources.setdefault(path, path + ".html")

    def listing(self, folder: str) -> str:
        return self.listings.setdefault(folder, posixpath.join(folder, "index.html"))

    # navigation --------------------------------------------------------------------------------------

    def linked_pages(self) -> set[str]:
        """Pages that some other page links to."""
        found: set[str] = set()
        for page in self.pages.values():
            for t in page.tokens:
                if t.type != "inline":
                    continue
                for href, _ in links_in(t):
                    target = self.target(href, page.src)
                    if target and target[0] in self.pages and target[0] != page.src:
                        found.add(target[0])
        return found

    def build_nav(self, project: Project) -> list[dict]:
        """Overview + index, then the index page's headings as groups and its listed pages as entries."""
        items: list[dict] = []
        seen: set[str] = set()

        def add(container: list[dict], page: Page, label: str) -> None:
            if page.src not in seen:
                labeled = re.match(rf"{ENTRY_LABEL}: ", page.title)
                container.append({"label": page.title if labeled else label, "page": page})
                seen.add(page.src)

        if readme := self.pages.get(project.readme):
            add(items, readme, "Overview")
        index = self.pages.get(project.index)
        if index:
            add(items, index, "Documentation")
            h2: dict | None = None
            h3: dict | None = None
            depth = 0
            in_row = row_listed = False
            for i, t in enumerate(index.tokens):
                if t.type in ("tr_open", "tr_close"):
                    in_row, row_listed = t.type == "tr_open", False
                if t.type == "heading_open" and t.tag in ("h2", "h3"):
                    node = {"label": inline_text(index.tokens[i + 1]).strip(), "children": []}
                    if t.tag == "h2" or h2 is None:
                        items.append(node)
                        h2, h3 = (node, None) if t.tag == "h2" else (None, node)
                    else:
                        h2["children"].append(node)
                        h3 = node
                elif t.type in ("bullet_list_open", "ordered_list_open", "table_open"):
                    depth += 1
                elif t.type in ("bullet_list_close", "ordered_list_close", "table_close"):
                    depth -= 1
                elif t.type == "inline" and depth > 0:
                    container = (h3 or h2 or {"children": items})["children"]
                    # Only a link that opens its list item or table row (after its label) lists a page;
                    # one further on is a cross-reference ("(why)", what to read first), no sidebar entry.
                    text = [
                        c for c in t.children or [] if c.type != "strong_open" and (c.nesting or c.content)
                    ]
                    opens = bool(text) and text[0].type == "link_open" and not row_listed
                    row_listed = row_listed or (in_row and not re.fullmatch(ENTRY_LABEL, t.content))
                    for href, label in links_in(t)[: 1 if opens else 0]:
                        found = self.target(href, index.src)
                        if found and found[0] in self.pages and found[0].startswith(project.dir + "/"):
                            add(container, self.pages[found[0]], label)
        self.check_listed(project, seen)
        # Pages the index doesn't list go under "More", unless another page links to them (e.g. a lab
        # file linked from its folder's README): those stay reachable without a sidebar entry.
        rest = [
            p
            for src, p in sorted(self.pages.items())
            if p.project is project and src not in seen and src not in self.linked
        ]
        if rest:
            items.append({"label": "More", "children": [{"label": p.title, "page": p} for p in rest]})
        return prune(items)

    def check_listed(self, project: Project, listed: set[str]) -> None:
        """Warn about pages under the project's ``docs/`` that its index doesn't list.

        A page in a subfolder whose own README is listed (e.g. ``docs/lab-files/``) counts as listed:
        that README introduces the folder's files.
        """
        docs = f"{project.dir}/docs"
        for src in sorted(self.pages):
            if not src.startswith(docs + "/") or src in listed:
                continue
            folder = posixpath.dirname(src)
            covered = False
            while folder != docs:
                if f"{folder}/README.md" in listed and f"{folder}/README.md" != src:
                    covered = True
                    break
                folder = posixpath.dirname(folder)
            if not covered:
                self.warnings.append(
                    f"{src}: not listed in {project.index}, so it has no proper sidebar entry"
                )


def assign_trails(items: list[dict], trail: tuple[str, ...]) -> None:
    """Give every page in the nav its sidebar label and the groups above it (for breadcrumbs)."""
    for it in items:
        if "page" in it:
            it["page"].label = it["label"]
            it["page"].trail = trail
        else:
            assign_trails(it["children"], (*trail, it["label"]))


def pages_in(items: list[dict]) -> Iterator[Any]:
    for it in items:
        if "page" in it:
            yield it["page"]
        else:
            yield from pages_in(it["children"])


def links_in(inline: Token) -> list[tuple[str, str]]:
    """(href, text) of every link in an inline token."""
    found, href, text = [], None, []
    for c in inline.children or []:
        if c.type == "link_open":
            href, text = c.attrGet("href"), []
        elif c.type == "link_close" and href:
            found.append((str(href), "".join(text).strip()))
            href = None
        elif href and c.type in ("text", "code_inline"):
            text.append(c.content)
    return found


def prune(items: list[dict]) -> list[dict]:
    """Drop groups without pages."""
    kept = []
    for it in items:
        if "children" in it:
            it["children"] = prune(it["children"])
            if not it["children"]:
                continue
        kept.append(it)
    return kept


# --- Rendering ----------------------------------------------------------------------------------------

CODE_FORMATTER = HtmlFormatter(nowrap=True)
SOURCE_FORMATTER = HtmlFormatter(
    cssclass="hl", linenos="inline", lineanchors="L", anchorlinenos=True, wrapcode=True
)


def code_html(code: str, lang: str) -> str:
    label = "" if lang in ("", "text", "txt", "plain") else lang
    body = highlight(code, lexer_for(lang if label else "text"), CODE_FORMATTER)
    return (
        f'<div class="code"><div class="code-bar"><span class="code-lang">{esc(label)}</span>'
        '<button class="copy" type="button" aria-label="Copy code">Copy</button></div>'
        f'<pre class="hl" tabindex="0"><code>{body}</code></pre></div>\n'
    )


def _fence(self: RendererHTML, tokens: Sequence[Token], idx: int, options: Any, env: Any) -> str:
    tok = tokens[idx]
    lang = tok.info.strip().split()[0] if tok.info.strip() else ""
    if lang == "mermaid":
        env["mermaid"] = True
        return f'<pre class="mermaid">{esc(tok.content)}</pre>\n'
    return code_html(tok.content, lang)


def _code_block(self: RendererHTML, tokens: Sequence[Token], idx: int, options: Any, env: Any) -> str:
    return code_html(tokens[idx].content, "")


def _heading_open(self: RendererHTML, tokens: Sequence[Token], idx: int, options: Any, env: Any) -> str:
    t = tokens[idx]
    return f'<{t.tag} id="{esc(t.meta["id"])}">'


def _heading_close(self: RendererHTML, tokens: Sequence[Token], idx: int, options: Any, env: Any) -> str:
    t, hid = tokens[idx], tokens[idx - 2].meta.get("id", "")
    anchor = (
        f'<a class="anchor" href="#{esc(hid)}" aria-label="Link to this section">#</a>'
        if t.tag != "h1"
        else ""
    )
    return f"{anchor}</{t.tag}>\n"


MD.add_render_rule("fence", _fence)
MD.add_render_rule("code_block", _code_block)
MD.add_render_rule("heading_open", _heading_open)
MD.add_render_rule("heading_close", _heading_close)
MD.add_render_rule("table_open", lambda self, t, i, o, e: '<div class="table-wrap"><table>\n')
MD.add_render_rule("table_close", lambda self, t, i, o, e: "</table></div>\n")


def prepare(site: Site, page: Page) -> None:
    """Rewrite links for the site and mark callouts and the meta line under the title."""
    toks = page.tokens
    for i, t in enumerate(toks):
        for c in t.children or []:
            if c.type == "link_open":
                href, external = site.resolve(str(c.attrGet("href") or ""), page)
                c.attrSet("href", href)
                if external:
                    c.attrSet("class", "ext")
                    c.attrSet("target", "_blank")
                    c.attrSet("rel", "noopener")
            elif c.type == "image":
                c.attrSet("src", site.image(str(c.attrGet("src") or ""), page))
        if t.type == "blockquote_open" and i + 2 < len(toks) and toks[i + 2].content.lstrip().startswith("⚠"):
            t.attrSet("class", "callout warn")
        if (
            t.type == "paragraph_open"
            and i >= 1
            and toks[i - 1].type == "heading_close"
            and toks[i - 1].tag == "h1"
            and re.search(r"\s·\s", toks[i + 1].content)
            and toks[i + 1].content.startswith("**")
        ):
            t.attrSet("class", "page-meta")


def render_tokens(tokens: list[Token], env: dict) -> str:
    out = MD.renderer.render(tokens, MD.options, env)
    # "**OWASP:** LLM06 · **Difficulty:** Easy" under a title becomes a row of chips.
    return re.sub(
        r'<p class="page-meta">(.*?)</p>',
        lambda m: (
            '<p class="page-meta">'
            + "".join(f'<span class="chip">{s.strip()}</span>' for s in re.split(r"\s+·\s+", m.group(1)))
            + "</p>"
        ),
        out,
        flags=re.DOTALL,
    )


def search_entries(page: Page) -> list[dict]:
    """One entry per section (intro, then each h2/h3) with its plain text."""
    entries: list[dict] = []
    current = {
        "u": page.out,
        "t": page.title,
        "h": "",
        "p": page.project.name if page.project else "Home",
        "x": [],
    }
    toks = page.tokens
    for i, t in enumerate(toks):
        if t.type == "heading_open" and t.tag in ("h2", "h3"):
            entries.append(current)
            current = {
                **current,
                "u": f"{page.out}#{t.meta['id']}",
                "h": inline_text(toks[i + 1]).strip(),
                "x": [],
            }
        elif t.type == "inline" and not (i >= 1 and toks[i - 1].type == "heading_open"):
            current["x"].append(inline_text(t))
        elif t.type in ("fence", "code_block") and not t.info.startswith("mermaid"):
            current["x"].append(t.content)  # whole: a reader searches for any line of a command
    entries.append(current)
    for e in entries:
        e["x"] = re.sub(r"\s+", " ", " ".join(e["x"])).strip()
    return [e for e in entries if e["x"] or e["h"]]


# --- HTML chrome --------------------------------------------------------------------------------------


def icon(name: str) -> str:
    paths = {
        "menu": '<path d="M4 6h16M4 12h16M4 18h16"/>',
        "search": '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',
        "sun": '<circle cx="12" cy="12" r="4"/><path d="M12 2.5V5m0 14v2.5M2.5 12H5m14 0h2.5M5.3 5.3 7 7m10 10 1.7 1.7M5.3 18.7 7 17M17 7l1.7-1.7"/>',
        "moon": '<path d="M20 13.5A8.5 8.5 0 1 1 10.5 4a7 7 0 0 0 9.5 9.5z"/>',
        "arrow-left": '<path d="M19 12H5m6-6-6 6 6 6"/>',
        "arrow-right": '<path d="M5 12h14m-6-6 6 6-6 6"/>',
        "file": '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/>',
    }
    return (
        f'<svg class="i i-{name}" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" '
        f'stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{paths[name]}</svg>'
    )


class Chrome:
    """The parts around a page's content: header tabs, sidebar, contents, pager and footer."""

    def __init__(self, site: Site, template: str, built: str) -> None:
        self.site, self.template, self.built = site, template, built

    def tabs(self, here: str, project: Project | None) -> str:
        links = [("Home", "index.html", None)] + [(p.name, out_path(p.readme), p) for p in PROJECTS]
        out = []
        for name, target, p in links:
            active = (p is project) if p or project else here == "index.html"
            cls = ' class="active" aria-current="true"' if active else ""
            dot = f'<span class="dot" data-project="{p.key}"></span>' if p else ""
            out.append(f'<a href="{rel(here, target)}"{cls}>{dot}{esc(name)}</a>')
        return "".join(out)

    def sidebar(self, here: str, project: Project | None, current: Page | None) -> str:
        if project is None:
            return ""
        mobile = '<nav class="mobile-tabs" aria-label="Projects">' + self.tabs(here, project) + "</nav>"
        head = (
            f'<a class="side-head" href="{rel(here, out_path(project.readme))}" data-project="{project.key}">'
            f'<span class="dot"></span>{esc(project.name)}</a>'
        )
        return mobile + head + self.nav_list(self.site.nav[project.key], here, current, 0)

    def nav_list(self, items: list[dict], here: str, current: Page | None, depth: int) -> str:
        out = [f'<ul class="nav nav-{depth}">']
        for it in items:
            if "page" in it:
                p = it["page"]
                active = ' class="active" aria-current="page"' if p is current else ""
                out.append(f'<li><a href="{rel(here, p.out)}"{active}>{esc(it["label"])}</a></li>')
            elif depth == 0:
                out.append(
                    f'<li class="nav-group"><p class="nav-title">{esc(it["label"])}</p>'
                    + self.nav_list(it["children"], here, current, 1)
                    + "</li>"
                )
            else:
                inside = current is not None and any(p is current for p in pages_in(it["children"]))
                out.append(
                    f'<li class="nav-sub"><details{" open" if inside else ""}><summary>{esc(it["label"])}</summary>'
                    + self.nav_list(it["children"], here, current, depth + 1)
                    + "</details></li>"
                )
        out.append("</ul>")
        return "".join(out)

    def toc(self, page: Page) -> str:
        if len(page.toc) < 2:
            return ""
        lis = "".join(
            f'<li class="lvl{lvl}"><a href="#{esc(hid)}">{esc(text)}</a></li>' for lvl, hid, text in page.toc
        )
        return f'<nav class="toc" aria-label="On this page"><p>On This Page</p><ul>{lis}</ul></nav>'

    def crumbs(self, here: str, project: Project | None, trail: tuple[str, ...], last: str) -> str:
        if project is None:
            return ""
        parts = [f'<a href="{rel(here, out_path(project.readme))}">{esc(project.name)}</a>']
        parts += [f"<span>{esc(t)}</span>" for t in trail]
        parts.append(f'<span aria-current="page">{esc(last)}</span>')
        return (
            '<nav class="crumbs" aria-label="Breadcrumbs">'
            + '<i aria-hidden="true">/</i>'.join(parts)
            + "</nav>"
        )

    def pager(self, page: Page) -> str:
        if not page.project:
            return ""
        order = self.site.order[page.project.key]
        if page not in order:
            return ""
        i = order.index(page)
        prev, nxt = (order[i - 1] if i > 0 else None), (order[i + 1] if i + 1 < len(order) else None)
        out = ['<nav class="pager" aria-label="Previous and next page">']
        if prev:
            out.append(
                f'<a class="prev" href="{rel(page.out, prev.out)}"><small>{icon("arrow-left")} Previous</small>{esc(prev.label)}</a>'
            )
        if nxt:
            out.append(
                f'<a class="next" href="{rel(page.out, nxt.out)}"><small>Next {icon("arrow-right")}</small>{esc(nxt.label)}</a>'
            )
        out.append("</nav>")
        return "".join(out)

    def fill(
        self,
        here: str,
        *,
        title: str,
        description: str,
        project: Project | None,
        body: str,
        sidebar: str = "",
        toc: str = "",
        crumbs: str = "",
        pager: str = "",
        source: str = "",
        body_class: str = "",
        mermaid: bool = False,
    ) -> str:
        root = rel(here, "index.html")[: -len("index.html")]
        foot = f"Generated {self.built}"
        if source:
            foot = f"{icon('file')} <code>{esc(source)}</code> · {foot}"
        values = {
            "title": esc(title if title == SITE_NAME else f"{title} · {SITE_NAME}"),
            "description": esc(description),
            "root": root,
            "project": project.key if project else "home",
            "body_class": body_class,
            "tabs": self.tabs(here, project),
            "sidebar": sidebar,
            "body": body,
            "toc": toc,
            "crumbs": crumbs,
            "pager": pager,
            "footer": foot,
            "mermaid": esc(MERMAID_URL) if mermaid else "",
            "icon_menu": icon("menu"),
            "icon_search": icon("search"),
            "icon_sun": icon("sun"),
            "icon_moon": icon("moon"),
        }
        return re.sub(r"\{\{(\w+)\}\}", lambda m: values[m.group(1)], self.template)


def first_paragraph(page: Page) -> str:
    for i, t in enumerate(page.tokens):
        if t.type == "paragraph_open":
            text = inline_text(page.tokens[i + 1]).strip()
            return text[:157] + "…" if len(text) > 160 else text
    return ""


def render_page(site: Site, chrome: Chrome, page: Page) -> str:
    env: dict = {}
    if page.src == "README.md":
        body, body_class = render_home(site, page, env), "home"
    else:
        body, body_class = f'<article class="prose">{render_tokens(page.tokens, env)}</article>', ""
    return chrome.fill(
        page.out,
        title=page.title,
        description=first_paragraph(page),
        project=page.project,
        body=body,
        sidebar=chrome.sidebar(page.out, page.project, page),
        toc=chrome.toc(page) if body_class != "home" else "",
        crumbs=chrome.crumbs(page.out, page.project, page.trail, page.label or page.title),
        pager=chrome.pager(page),
        source=page.src,
        body_class=body_class,
        mermaid=bool(env.get("mermaid")),
    )


def render_home(site: Site, page: Page, env: dict) -> str:
    """The workspace README as a landing page: hero, one card per project from its table, then the rest."""
    toks = page.tokens
    find = lambda typ, start=0: next((i for i in range(start, len(toks)) if toks[i].type == typ), None)  # noqa: E731
    h1, para, table = find("heading_open"), find("paragraph_open"), find("table_open")
    end = find("table_close", table or 0)
    if None in (h1, para, table, end):
        return render_tokens(toks, env)
    cards = []
    rows = [i for i in range(table, end) if toks[i].type == "tr_open"][1:]  # skip the header row
    for r in rows:
        cells = [toks[j] for j in range(r, end) if toks[j].type == "inline"][:3]
        links = links_in(cells[0]) if cells else []
        project = next((p for p in PROJECTS if links and p.dir in links[0][0]), None)
        if not project:
            continue
        desc = MD.renderer.renderInline(cells[1].children or [], MD.options, env) if len(cells) > 1 else ""
        desc = re.sub(r"^<strong>[^<]*</strong>:\s*", "", desc)  # the card title already names it
        desc = desc[:1].upper() + desc[1:]
        url = inline_text(cells[2]).strip() if len(cells) > 2 else ""
        chips = []
        for it in site.nav[project.key]:
            if it.get("page") and it["label"] in ("Overview", "Documentation"):
                continue
            groups = [g for g in it.get("children", []) if "children" in g] or [it]
            for g in groups:
                first = next(pages_in([g]), None)
                if first:
                    chips.append(f'<a href="{rel(page.out, first.out)}">{esc(g["label"])}</a>')
        cards.append(
            f'<section class="card" data-project="{project.key}">'
            f'<div class="card-head"><span class="dot"></span><h2>{esc(project.name)}</h2>'
            + (f'<span class="pill">{esc(url.replace("http://", ""))}</span>' if url else "")
            + f"</div><p>{desc}</p>"
            + (f'<div class="card-chips">{"".join(chips)}</div>' if chips else "")
            + '<div class="card-actions">'
            f'<a class="btn primary" href="{rel(page.out, out_path(project.index))}">Documentation</a>'
            f'<a class="btn" href="{rel(page.out, out_path(project.readme))}">Overview</a></div></section>'
        )
    lead = MD.renderer.renderInline(toks[para + 1].children or [], MD.options, env)
    hero = (
        '<section class="hero"><img src="assets/favicon.svg" alt="" width="64" height="64">'
        f"<h1>{esc(inline_text(toks[h1 + 1]))}</h1><p>{lead}</p></section>"
    )
    # The pre-release note, which stands before the table; starting at the quote leaves out the banner.
    between = toks[para + 3 : table]
    note_start = next((i for i, t in enumerate(between) if t.type == "blockquote_open"), len(between))
    note = render_tokens(between[note_start:], env)
    rest = render_tokens(toks[end + 1 :], env)
    return (
        f'{hero}<div class="prose home-note">{note}</div><div class="cards">{"".join(cards)}</div>'
        f'<article class="prose home-prose">{rest}</article>'
    )


def render_source(chrome: Chrome, path: str, out: str) -> str:
    text = (ROOT / path).read_text(encoding="utf-8", errors="replace")
    code = highlight(text, lexer_for(filename=path), SOURCE_FORMATTER)
    project = project_of(path)
    name = posixpath.basename(path)
    body = (
        f'<article class="prose source-body"><h1>{esc(name)}</h1><p class="source-path"><code>{esc(path)}</code> · '
        f'{len(text.splitlines())} lines</p><div class="code source">{code}</div></article>'
    )
    return chrome.fill(
        out,
        title=name,
        description=f"Source of {path}",
        project=project,
        body=body,
        sidebar=chrome.sidebar(out, project, None),
        crumbs=chrome.crumbs(out, project, ("Source",), name),
        source=path,
        body_class="source-page",
    )


def render_listing(site: Site, chrome: Chrome, folder: str, out: str) -> str:
    project = project_of(folder)
    rows = []
    for f in sorted((ROOT / folder).iterdir()):
        if f.name.startswith(".") or not f.is_file() or f.suffix == ".pyc":
            continue
        path = f.relative_to(ROOT).as_posix()
        if path in site.pages:
            p = site.pages[path]
            rows.append(f'<li><a href="{rel(out, p.out)}">{esc(p.title)}</a> <code>{esc(f.name)}</code></li>')
        else:
            rows.append(f'<li><a href="{rel(out, site.source(path))}"><code>{esc(f.name)}</code></a></li>')
    body = (
        f'<article class="prose"><h1>{esc(posixpath.basename(folder))}/</h1><p class="source-path"><code>{esc(folder)}/</code></p>'
        f'<ul class="listing">{"".join(rows)}</ul></article>'
    )
    return chrome.fill(
        out,
        title=posixpath.basename(folder) + "/",
        description=f"Files in {folder}",
        project=project,
        body=body,
        sidebar=chrome.sidebar(out, project, None),
        crumbs=chrome.crumbs(out, project, (), posixpath.basename(folder) + "/"),
        body_class="listing-page",
    )


def pygments_css() -> str:
    styles = set(get_all_styles())
    light = "default"  # its comment and name colors meet WCAG AA on the code background
    dark = "github-dark" if "github-dark" in styles else "monokai"

    def defs(style: str, prefix: str) -> str:
        lines = HtmlFormatter(style=style).get_style_defs(prefix).splitlines()
        return "\n".join(line for line in lines if line.startswith(prefix))

    return "\n".join(
        [
            "/* Generated by docs/generator/build.py from Pygments styles. */",
            defs(light, ".hl"),
            "@media screen {",
            defs(dark, ':root[data-theme="dark"] .hl'),
            "}",
            "@media screen and (prefers-color-scheme: dark) {",
            defs(dark, ':root:not([data-theme="light"]) .hl'),
            "}",
            ".hl, .hl pre, .hl span { background: transparent !important; }",
        ]
    )


# --- Build --------------------------------------------------------------------------------------------


def write(path: Path, text: str, written: set[Path]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists() or path.read_text(encoding="utf-8") != text:
        path.write_text(text, encoding="utf-8")
    written.add(path.resolve())


def copy(src: Path, dest: Path, written: set[Path]) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    s = src.stat()
    if not dest.exists() or (dest.stat().st_size, dest.stat().st_mtime) != (s.st_size, s.st_mtime):
        shutil.copy2(src, dest)
    written.add(dest.resolve())


def build() -> Site:
    started = time.perf_counter()
    site = Site()
    chrome = Chrome(
        site, (HERE / "template.html").read_text(encoding="utf-8"), dt.date.today().strftime("%d %b %Y")
    )
    written: set[Path] = set()
    for page in site.pages.values():
        prepare(site, page)
    search = []
    for page in site.pages.values():
        write(OUT / page.out, render_page(site, chrome, page), written)
        search += search_entries(page)
    for folder, out in list(site.listings.items()):
        write(OUT / out, render_listing(site, chrome, folder, out), written)
    for path, out in list(site.sources.items()):
        write(OUT / out, render_source(chrome, path, out), written)
    for path in sorted(site.images):
        copy(ROOT / path, OUT / path, written)
    assets = OUT / "assets"
    for f in (HERE / "assets").iterdir():
        write(assets / f.name, f.read_text(encoding="utf-8"), written)
    write(assets / "favicon.svg", FAVICON.read_text(encoding="utf-8"), written)
    write(assets / "pygments.css", pygments_css(), written)
    payload = json.dumps(search, ensure_ascii=False, separators=(",", ":"))
    write(assets / "search-index.js", f"window.DOCS_SEARCH={payload};\n", written)
    for f in sorted(OUT.rglob("*"), reverse=True):  # remove pages whose Markdown is gone
        if f.is_file() and f.resolve() not in written:
            f.unlink()
        elif f.is_dir() and not any(f.iterdir()):
            f.rmdir()
    took = time.perf_counter() - started
    print(
        f"Built {len(site.pages)} pages, {len(site.sources)} source pages and {len(site.listings)} folder listings "
        f"into {OUT.relative_to(ROOT)}/ in {took:.1f} s."
    )
    for w in site.warnings:
        print(f"  warning: {w}")
    return site


def watched(site: Site) -> dict[Path, float]:
    """Modification times of everything a rebuild depends on: the Markdown, the generator, the images
    (and other copied files) and the source files shown as pages that the last build found."""
    files = [ROOT / f for f in source_files()] + [f for f in HERE.rglob("*") if f.is_file()]
    files += [ROOT / f for f in site.images] + [ROOT / f for f in site.sources] + [FAVICON]
    return {f: f.stat().st_mtime for f in files if f.exists()}


def serve(port: int, site: Site) -> None:
    class Quiet(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *args: Any) -> None:
            pass

    handler = functools.partial(Quiet, directory=str(OUT))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", port), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    print(f"Serving http://127.0.0.1:{port}/  (rebuilds when a source file changes; Ctrl+C stops)")
    state = watched(site)
    try:
        while True:
            time.sleep(1)
            now = watched(site)
            if now != state:
                try:
                    site = build()
                except Exception as exc:  # noqa: BLE001  keep serving; the next save may fix it
                    print(f"  build failed: {exc}")
                state = watched(site)
    except KeyboardInterrupt:
        server.shutdown()


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Build the Vaelqairn workspace docs as a static site in docs/html/."
    )
    ap.add_argument("--serve", action="store_true", help="serve the site and rebuild when files change")
    ap.add_argument("--port", type=int, default=8000, help="port for --serve (default 8000)")
    ap.add_argument(
        "--strict",
        action="store_true",
        help="exit 1 on broken links, anchors or images, or pages docs/README.md does not list",
    )
    ap.add_argument("--clean", action="store_true", help="delete docs/html/ before building")
    args = ap.parse_args()
    sys.stdout.reconfigure(line_buffering=True)  # show the URL and rebuilds at once, also when piped
    if args.clean and OUT.exists():
        shutil.rmtree(OUT)
    site = build()
    if args.strict and site.warnings:
        sys.exit(1)
    if args.serve:
        serve(args.port, site)


if __name__ == "__main__":
    main()
