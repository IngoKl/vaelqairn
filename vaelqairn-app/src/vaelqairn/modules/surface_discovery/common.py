"""Shared constants for Site & API Discovery, imported by both the probe pass (the module class in
``__init__``) and the summary (:mod:`.summary`). No imports from the other two package modules, so
both use it without a cycle."""

from __future__ import annotations

AI_DOC_TAG = "ai_doc"
WELL_KNOWN_TAG = "well_known"
SPEC_TAG = "spec"
AI_API_TAG = "ai_api"
MAX_BODY_BYTES = 262_144  # read at most 256 KiB of any body (never a large/binary dump)
MAX_PREVIEW = 1500
#: AI/LLM doc bodies are kept in full (scrubbed) up to this size in ``ai.docs[].content``, so the
#: results viewer can show an over-share further down the file than the ``output_text`` preview reaches.
MAX_AI_DOC_BODY = 16_384
CRAWL_FETCH_CAP = 60  # HTML pages fetched by the crawl, independent of the request budget
OPTIONS_CAP = 25  # OPTIONS probes sent to learn an endpoint's methods
CORS_CAP = 25  # API endpoints given one Origin-reflecting GET to check CORS
SOURCEMAP_CAP = 15  # same-origin JS source maps fetched to count their declared sources
#: Path prefixes whose own not-found response is fingerprinted (a JSON 404 under /api can differ from a
#: 200 SPA shell under /), so a soft 404 is caught per area rather than only at the root.
NF_PREFIXES = ("/", "/api")
