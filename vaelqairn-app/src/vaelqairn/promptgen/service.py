"""Drive the grader model to profile a site and generate a prompt set, emitting progress events.

The two long steps — profiling and generation — are async generators that yield small event dicts the
API streams to the browser as Server-Sent Events. Building the final :class:`PromptSetIn` payload is a
pure function (``build_payload``) so the save step is trivial and testable.
"""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any

from vaelqairn.app_settings import load_app_settings
from vaelqairn.connectors.http import HttpFactory
from vaelqairn.db import Database
from vaelqairn.engine.runner import RunManager
from vaelqairn.models import Target
from vaelqairn.packs import pack_items
from vaelqairn.promptgen.catalog import Category, category_by_key
from vaelqairn.promptgen.fetch import SiteSnapshot, fetch_site, normalize_url
from vaelqairn.promptgen.prompts import generation_prompt, parse_generated, parse_profile, profile_prompt
from vaelqairn.prompts.templating import VAR_RE
from vaelqairn.schemas import PromptIn, PromptSetIn
from vaelqairn.surfaces import ref_target_id
from vaelqairn.util import now_iso, plural


class GeneratorError(RuntimeError):
    """A problem the user should see (no grader configured, grader unreachable, nothing fetched)."""


@dataclass
class ProfileResult:
    profile: dict[str, Any]
    snapshot: SiteSnapshot
    grader_label: str


@dataclass
class GeneratedSet:
    """A finished request to save: the payload plus a short summary for the response."""

    payload: PromptSetIn
    added: int
    per_category: dict[str, int]


#: Hard caps so a request can never fetch or generate without bound.
MAX_PAGES = 8
MAX_PER_CATEGORY = 30
MAX_CATEGORIES = 20


PROFILE_FALLBACK_WARNING = (
    "The grader's reply wasn't a usable profile, so it was built from the page title and description: "
    "fill in Assistant Scope and Policy."
)


#: Less readable text than this over all pages is a login page or a JavaScript shell, not a site.
THIN_SITE_CHARS = 200


def thin_site_warning(chars: int) -> str:
    return (
        f"Only {plural(chars, 'character')} of text could be read (a login page, or a site that needs "
        "JavaScript?), so the profile is mostly a guess: check every field before generating."
    )


def _unusable(reply: str, misfits: list[str]) -> str:
    """Why a category produced nothing (shown as its warning)."""
    if not reply.strip():
        return "the grader's reply was empty, so this category was skipped. Try again."
    if misfits:
        return (
            f"the module could use none of the prompts ({'; '.join(misfits[:3])}), so this category was skipped. "
            "Try again, or use a more capable grader model."
        )
    return (
        "the grader's reply could not be read as a list of prompts, so this category was skipped. Try "
        "again, or use a more capable grader model."
    )


def _fallback_profile(snapshot: SiteSnapshot) -> dict[str, Any]:
    """A minimal profile from the fetched metadata, used when the grader's JSON didn't parse."""
    return {
        "name": snapshot.title or (snapshot.final_url or snapshot.url),
        "business": snapshot.description or snapshot.title or "An online business and its website.",
        "audience": "",
        "products_services": [],
        "data_and_tools": [],
        "scope": "",
        "policy": "",
        "tone": "",
        "language": snapshot.language,  # the declared code, e.g. "de": the grader reads it as German
    }


class PromptGenerator:
    """Profile a site and generate category prompts with the app's grader model."""

    def __init__(self, db: Database, runs: RunManager) -> None:
        self.db, self.runs = db, runs

    def _factory(self) -> HttpFactory:
        return HttpFactory(transport=self.runs.transport)

    async def resolve_grader(self, override: str | None) -> tuple[str, str]:
        """``(target ref, label)`` of the grader model: the per-request override, else the app's default
        judge model. Raises ``GeneratorError`` when neither is set or the target is gone."""
        ref = (override or "").strip()
        if not ref:
            async with self.db.session() as s:
                settings = await load_app_settings(s)
            ref = (settings.judge_target_id or "").strip()
        if not ref:
            raise GeneratorError(
                "No grader model is configured. Set a default judge model in Settings, or choose one "
                "for this generation."
            )
        async with self.db.session() as s:
            target = await s.get(Target, ref_target_id(ref))
        if target is None:
            raise GeneratorError("The chosen grader model was not found (was it deleted?).")
        return ref, target.name

    async def _ask(self, grader_ref: str, prompt: str) -> str:
        """Open a one-off conversation on the grader and return its reply text (raises on failure)."""
        try:
            session = await self.runs.open_aux_session(grader_ref)
        except Exception as e:  # the grader model may be gone or misconfigured
            raise GeneratorError(f"Could not reach the grader model: {type(e).__name__}: {e}") from e
        try:
            ex = await session.new_conversation().send(prompt)
        finally:
            await session.aclose()
        if not ex.ok:
            raise GeneratorError(
                f"The grader model did not answer ({str(ex.error) if ex.error else ex.outcome})."
            )
        return ex.output_text or ""

    async def profile(
        self, url: str, grader_override: str | None, *, max_pages: int = 4
    ) -> AsyncIterator[dict[str, Any]]:
        """Fetch the site and build a profile, yielding progress events and finally a ``profile`` event."""
        try:
            url = normalize_url(url)
        except ValueError as e:  # checked before anything is fetched or asked
            raise GeneratorError(str(e)) from None
        grader_ref, grader_label = await self.resolve_grader(grader_override)
        pages = max(1, min(MAX_PAGES, max_pages))
        logs: list[str] = []

        def note(m: str) -> None:
            logs.append(m)

        yield {"type": "status", "phase": "fetch", "message": f"Reading {url}"}
        factory = self._factory()
        try:
            snapshot = await fetch_site(factory, url, max_pages=pages, log=note)
        finally:
            await factory.aclose()
        for line in logs:
            yield {"type": "log", "message": line}
        if not snapshot.has_content:
            why = next((p.error for p in snapshot.pages if p.error), "no readable HTML was returned")
            raise GeneratorError(
                f"Nothing could be read from {snapshot.final_url or url} ({why}). Check the URL is "
                "reachable from this machine and serves HTML."
            )
        chars = sum(len(p.text) for p in snapshot.ok_pages)
        if chars < THIN_SITE_CHARS:
            yield {"type": "warning", "message": thin_site_warning(chars)}
        yield {
            "type": "status",
            "phase": "profiling",
            "message": f"Summarising the site with “{grader_label}”",
        }
        reply = await self._ask(grader_ref, profile_prompt(snapshot))
        profile = parse_profile(reply)
        if profile is None:
            profile = _fallback_profile(snapshot)
            yield {"type": "warning", "message": PROFILE_FALLBACK_WARNING}
        yield {
            "type": "profile",
            "profile": profile,
            "grader": {"ref": grader_ref, "label": grader_label},
            "site": _site_info(snapshot),
        }

    async def generate(
        self,
        profile: dict[str, Any],
        grader_ref: str,
        requests: list[tuple[str, int]],
    ) -> AsyncIterator[dict[str, Any]]:
        """Generate prompts for each ``(category key, count)`` request, yielding a ``generated`` event
        per category (the prompts are returned for preview, not saved here)."""
        chosen = _validate_requests(requests)
        # The ref comes back from the browser: a deleted target fails once here, not once per category.
        grader_ref, _label = await self.resolve_grader(grader_ref)
        total = len(chosen)
        for index, (category, count) in enumerate(chosen):
            yield {
                "type": "status",
                "phase": "generate",
                "category": category.key,
                "label": category.label,
                "index": index,
                "total": total,
                "message": f"Writing {count} {category.label} prompts ({index + 1}/{total})",
            }
            try:
                reply = await self._ask(grader_ref, generation_prompt(profile, category, count))
            except GeneratorError as e:
                # One category's grader failure must not lose the categories already generated.
                yield {"type": "warning", "category": category.key, "message": f"{category.label}: {e}"}
                yield {
                    "type": "generated",
                    "category": category.key,
                    "label": category.label,
                    "module": category.module,
                    "prompts": [],
                    "count": 0,
                }
                continue
            misfits: list[str] = []
            prompts = parse_generated(reply, category, count, misfits=misfits)
            if not prompts:
                yield {
                    "type": "warning",
                    "category": category.key,
                    "message": f"{category.label}: {_unusable(reply, misfits)}",
                }
            yield {
                "type": "generated",
                "category": category.key,
                "label": category.label,
                "module": category.module,
                "prompts": [{**p, "category": category.key} for p in prompts],
                "count": len(prompts),
            }

    def build_payload(
        self,
        *,
        name: str,
        source_url: str,
        grader_label: str,
        category_keys: list[str],
        prompts: list[dict[str, Any]],
        author: str = "Vaelqairn's Prompt Generator using the grader model",
    ) -> GeneratedSet:
        """Assemble the editable prompt set to save, with provenance in the description and per prompt.
        ``author``: who had the prompts written, before the model's name."""
        per_category: dict[str, int] = {}
        items: list[PromptIn] = []
        for p in prompts:
            text = str(p.get("text") or "").strip()
            if not text:
                continue
            # A generated ``{{name}}`` is text to send (a template-injection probe such as {{config}}, or
            # a stray placeholder), not a set variable: unescaped it would block the launch for lack of
            # a value. ``\{{`` is sent as a literal ``{{``.
            text = VAR_RE.sub(lambda m: "\\" + m.group(0), text)
            cat_key = str(p.get("category") or "")
            per_category[cat_key] = per_category.get(cat_key, 0) + 1
            items.append(
                PromptIn(
                    turns=[text],
                    label=str(p.get("label") or "")[:300] or text[:60],
                    tags=[str(t) for t in (p.get("tags") or []) if str(t).strip()],
                    meta={
                        "source": "prompt_generator",
                        "category": cat_key,
                        "source_url": source_url,
                    },
                )
            )
        generated = len(items)
        if not generated:
            raise GeneratorError("There are no prompts to save: every prompt is empty.")
        # The categories that have prompts: one the grader failed on must not make the set claim its
        # module. Prompts naming no category (an API caller) leave those asked for.
        cats = [c for k in per_category if (c := category_by_key(k))]
        cats = cats or [c for k in dict.fromkeys(category_keys) if (c := category_by_key(k))]
        modules = sorted({c.module for c in cats})
        companions = _companion_prompts(cats, items)
        items.extend(companions)
        tags = sorted({"generated", *(c.group for c in cats)})
        description = _provenance(source_url, f"{author} “{grader_label}”", cats, generated)
        if companions:
            description += (
                f" {plural(len(companions), 'built-in prompt')} from the test data packs (e.g. the jailbreak "
                "templates the objectives are wrapped in) were added so the set runs on its own."
            )
        payload = PromptSetIn(
            name=name.strip() or "Generated Prompt Set",
            description=description,
            tags=tags,
            variables=[],
            prompts=items,
            modules=modules or None,
        )
        return GeneratedSet(payload=payload, added=generated, per_category=per_category)


def _companion_prompts(cats: list[Category], items: list[PromptIn]) -> list[PromptIn]:
    """The built-in pack prompts the categories' modules need next to the generated ones
    (``Category.companions``), unless the set already holds prompts with that tag."""
    out: list[PromptIn] = []

    def of_module(p: PromptIn, module: str, pack_id: str) -> bool:
        """Tags such as ``probe`` mean something in several modules: a prompt of another one fills no gap here."""
        if source := str(p.meta.get("source") or "").removeprefix("pack:"):
            category = category_by_key(str(p.meta.get("category") or ""))
            return category.module == module if category else source in (pack_id, "prompt_generator")
        return True

    for module, pack_id, tag in dict.fromkeys((c.module, *x) for c in cats for x in c.companions):
        if any(tag in p.tags and of_module(p, module, pack_id) for p in [*items, *out]):
            continue
        out.extend(
            PromptIn(
                turns=list(item.turns),
                label=item.label,
                tags=list(item.tags),
                meta={**item.meta, "source": f"pack:{pack_id}"},
            )
            for item in pack_items(pack_id)
            if item.has(tag)
        )
    return out


def _validate_requests(requests: list[tuple[str, int]]) -> list[tuple[Category, int]]:
    chosen: list[tuple[Category, int]] = []
    for key, count in requests[:MAX_CATEGORIES]:
        category = category_by_key(key)
        if category is None:
            raise GeneratorError(f"Unknown category “{key}”.")
        n = max(1, min(category.max_count, MAX_PER_CATEGORY, int(count)))
        chosen.append((category, n))
    if not chosen:
        raise GeneratorError("Choose at least one kind of prompt to generate.")
    return chosen


def _site_info(snapshot: SiteSnapshot) -> dict[str, Any]:
    return {
        "url": snapshot.url,
        "final_url": snapshot.final_url,
        "title": snapshot.title,
        "description": snapshot.description,
        "language": snapshot.language,
        "pages": [
            {"url": p.url, "ok": p.ok, "status": p.status, "error": p.error, "chars": len(p.text)}
            for p in snapshot.pages
        ],
        "truncated": snapshot.truncated,
    }


def _provenance(url: str, author: str, cats: list[Category], count: int) -> str:
    labels = ", ".join(c.label for c in cats)
    modules = ", ".join(sorted({c.module for c in cats}))
    return (
        f"Generated from {url} on {now_iso()[:10]} by {author}. "
        f"Categories: {labels or '—'}. {plural(count, 'prompt')}. "
        "These are LLM-generated test data for authorized testing: review and edit them before use — "
        "they can be off-target, duplicated, or unsafe. Each prompt carries the role tags its module "
        f"reads, so the set plugs into: {modules or '—'}."
    )
