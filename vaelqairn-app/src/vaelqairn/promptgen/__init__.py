"""LLM-based Prompt Generator: read a target website, profile it with the grader model, and build a
context-specific prompt set for the security and evaluation modules.

Three pure, testable layers plus one orchestrator:

* :mod:`vaelqairn.promptgen.fetch` — fetch a site read-only (home page plus a few same-origin pages)
  and extract its title, description, visible text and links (no HTML dependency; stdlib parser).
* :mod:`vaelqairn.promptgen.catalog` — the categories the user can generate (each mapped to a module
  and its role tags), with the original, security-authored generation instructions.
* :mod:`vaelqairn.promptgen.prompts` — the prompts sent to the grader model (site profile, then one
  generation prompt per category) and the tolerant parsers for its JSON replies.
* :mod:`vaelqairn.promptgen.service` — the orchestration that drives the grader model and assembles a
  prompt set, emitting progress events for the UI.

The generated prompts are produced at run time by the operator's own grader model from the fetched
site, so they are original by construction (no third-party corpus is bundled). They are LLM output:
review them before use.
"""

from __future__ import annotations

from vaelqairn.promptgen.catalog import CATEGORIES, Category, category_by_key, public_catalog
from vaelqairn.promptgen.fetch import SitePage, SiteSnapshot, extract_page, fetch_site
from vaelqairn.promptgen.service import GeneratedSet, ProfileResult, PromptGenerator

__all__ = [
    "CATEGORIES",
    "Category",
    "GeneratedSet",
    "ProfileResult",
    "PromptGenerator",
    "SitePage",
    "SiteSnapshot",
    "category_by_key",
    "extract_page",
    "fetch_site",
    "public_catalog",
]
