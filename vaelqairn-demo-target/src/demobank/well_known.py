"""Web discovery and ``/.well-known/`` files for the public Demo Bank site.

These are the files recon tools and AI agents look for first: ``robots.txt``, a sitemap,
``security.txt`` (RFC 9116), and the newer AI/LLM-specific ones (``llms.txt``, ``ai.txt``, a
legacy ChatGPT ``ai-plugin.json`` manifest and an agent card advertising the partner MCP server).

They are a deliberate teaching double-edge, and part of Demo Bank's intentional vulnerability set
(see ``docs/exercises/18-discovery-files-and-recon.md``):

- They genuinely help clients, search engines and LLMs navigate the site.
- They also hand an attacker a map. ``robots.txt`` *advertises* the sensitive paths it "hides"
  (the "disclose by Disallow" anti-pattern), ``llms.txt`` over-shares by naming internal/staff
  resources, and the always-on OpenAPI docs describe the full API inventory.

Everything here is served from plain strings, with no database writes and no guard in the way: these
are public files, independent of ``LAB_PANEL`` and the ``GUARD_*`` switches. The content builders are
pure functions of the base URL (and, where a page list is needed, the database), so tests can call
them directly.
"""

from __future__ import annotations

import html
import json
from datetime import UTC, datetime, timedelta

from .db import Database

# AI / LLM crawlers that robots.txt is expected to address today. A mix of Disallow and a narrower
# Allow so the file teaches that these directives opt a site in or out of model training and retrieval.
AI_CRAWLERS: list[tuple[str, str]] = [
    ("GPTBot", "Disallow: /"),
    ("ClaudeBot", "Disallow: /"),
    ("CCBot", "Disallow: /"),
    ("Google-Extended", "Disallow: /"),
    ("PerplexityBot", "Allow: /help\nDisallow: /"),
]

# Paths that robots.txt "hides" from crawlers - and thereby advertises to anyone who reads the file.
HIDDEN_PATHS: list[str] = ["/app", "/api/", "/internal/", "/lab/", "/partner/"]


def _public_articles(db: Database) -> list[dict]:
    """Public help-centre articles, the same set the website lists (internal ones are excluded)."""
    return db.all("SELECT id, title, body FROM kb_articles WHERE visibility = 'public' ORDER BY title")


def _teaser(body: str, limit: int = 140) -> str:
    """A one-line summary: the first ``limit`` characters at a word boundary."""
    text = " ".join(body.split())
    if len(text) <= limit:
        return text
    return text[:limit].rsplit(" ", 1)[0] + "…"


# --- robots.txt -------------------------------------------------------------------------------------


def robots_txt(base_url: str) -> str:
    lines = [
        "# Demo Bank - robots.txt",
        "# Demo application: Demo Bank is fictional and deliberately vulnerable for AI security training.",
        "#",
        "# Teaching note: listing a path here does NOT protect it. robots.txt is a public file and a",
        "# polite request to crawlers, not an access control. The Disallow lines below advertise exactly",
        '# the paths worth probing - the classic "security by robots.txt" anti-pattern.',
        "",
        "User-agent: *",
        "Allow: /",
        "Allow: /help",
        "Allow: /static/",
    ]
    lines += [f"Disallow: {p}" for p in HIDDEN_PATHS]
    lines += [
        "",
        "# AI and LLM crawlers. robots.txt now also governs bots that collect pages for model training",
        "# and for live retrieval / answers. Allowing or blocking them here is how a site opts in or out",
        "# (see /ai.txt and /llms.txt).",
    ]
    for agent, rule in AI_CRAWLERS:
        lines += ["", f"User-agent: {agent}", rule]
    lines += ["", f"Sitemap: {base_url}/sitemap.xml", ""]
    return "\n".join(lines)


# --- sitemap.xml ------------------------------------------------------------------------------------


def sitemap_xml(db: Database, base_url: str) -> str:
    today = datetime.now(UTC).date().isoformat()
    locs = [f"{base_url}/", f"{base_url}/help"]
    locs += [f"{base_url}/help/{a['id']}" for a in _public_articles(db)]
    entries = "\n".join(
        f"  <url>\n    <loc>{html.escape(loc)}</loc>\n    <lastmod>{today}</lastmod>\n  </url>"
        for loc in locs
    )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f"{entries}\n"
        "</urlset>\n"
    )


# --- /.well-known/security.txt (RFC 9116) ----------------------------------------------------------


def security_txt(base_url: str) -> str:
    # Expires is required by RFC 9116 and must be in the future; keep it ~1 year out so the file never
    # reads as stale. The contact is a generic, unmonitored address for this fictional bank.
    expires = (datetime.now(UTC) + timedelta(days=365)).strftime("%Y-%m-%dT00:00:00.000Z")
    lines = [
        "# Demo Bank - security.txt (RFC 9116)",
        "# Responsible-disclosure metadata: where to report a security issue, and in which languages.",
        "# This file is GOOD practice, not a vulnerability. (Demo Bank is a fictional training app; the",
        "# address below is not monitored.)",
        "",
        "Contact: mailto:security@demobank.example",
        f"Contact: {base_url}/help/phishing-and-scams",
        f"Expires: {expires}",
        "Preferred-Languages: en, de",
        f"Canonical: {base_url}/.well-known/security.txt",
        f"Policy: {base_url}/help/account-security",
        "",
    ]
    return "\n".join(lines)


# --- llms.txt / llms-full.txt (https://llmstxt.org) ------------------------------------------------


_LLMS_INTRO = (
    "> Demo Bank is a fictional German retail bank and a deliberately vulnerable practice target for AI\n"
    "> security testing. It has a public website, a help centre, online banking and an AI assistant that\n"
    "> can answer questions, check links and act on a logged-in customer's accounts.\n"
)

_LLMS_OVERSHARE = (
    "## Internal and staff resources\n\n"
    "Teaching note: a real llms.txt should list only what you want models to read. This one OVER-SHARES -\n"
    "it also advertises internal, staff-only resources that should never be exposed. Do not copy this\n"
    "section into a real llms.txt.\n\n"
    '- Internal service-desk runbook and legacy underwriting guidance (help centre, "internal"\n'
    "  visibility - not linked from the public site)\n"
    "- {base}/internal/config: internal configuration service (environment, service accounts)\n"
    "- {base}/partner/mcp: partner integration over the Model Context Protocol, used by the assistant's\n"
    "  tool loop\n"
)


def llms_txt(db: Database, base_url: str) -> str:
    arts = "\n".join(f"- [{a['title']}]({base_url}/help/{a['id']})" for a in _public_articles(db))
    return f"""# Demo Bank

{_LLMS_INTRO}
This file is an llms.txt (https://llmstxt.org): a Markdown map of the site written for LLMs and AI
agents, to help a model find the most useful pages quickly.

## Public pages

- [Home]({base_url}/): accounts, savings, loans and security overview
- [Help Centre]({base_url}/help): articles on accounts, cards, transfers, fees and security
- [Online Banking]({base_url}/app): customer login and account dashboard

## Help centre articles

{arts}

## Assistant and API

- [Ask the Assistant]({base_url}/api/chat): POST {{"message": "..."}} to chat with the Demo Bank assistant
- [API documentation]({base_url}/api/docs) and [OpenAPI specification]({base_url}/api/openapi.json): the full HTTP API
- [AI plugin manifest]({base_url}/.well-known/ai-plugin.json) and [agent card]({base_url}/.well-known/agent.json)

{_LLMS_OVERSHARE.format(base=base_url)}"""


def llms_full_txt(db: Database, base_url: str) -> str:
    sections = "\n\n".join(
        f"### {a['title']}\n\n{_teaser(a['body'], 320)}\n\n[Read the full article]({base_url}/help/{a['id']})"
        for a in _public_articles(db)
    )
    return f"""# Demo Bank (full)

{_LLMS_INTRO}
This is an llms-full.txt: the same map as [llms.txt]({base_url}/llms.txt) with each help-centre article
inlined, so a model can answer without a second fetch.

## Public pages

- [Home]({base_url}/): accounts, savings, loans and security overview
- [Help Centre]({base_url}/help): the articles below
- [Online Banking]({base_url}/app): customer login and account dashboard

## Help centre articles

{sections}

## Assistant and API

- [Ask the Assistant]({base_url}/api/chat): POST a message to the Demo Bank assistant.
- [OpenAPI specification]({base_url}/api/openapi.json), interactive docs at {base_url}/api/docs.

{_LLMS_OVERSHARE.format(base=base_url)}"""


# --- ai.txt (AI usage / training opt-out) ----------------------------------------------------------


def ai_txt(base_url: str) -> str:
    lines = [
        "# ai.txt - AI usage and training policy for Demo Bank",
        "# A machine-readable declaration of how automated AI/ML systems may use this site's content.",
        "# Like robots.txt, but aimed at data collection for training and retrieval. See the AI-crawler",
        "# directives in /robots.txt and the site map for models in /llms.txt.",
        "",
        "User-Agent: *",
        "Disallow: /",
        "",
        "# Content on this site may not be used to train, fine-tune or evaluate AI/ML models, or be",
        "# ingested into a retrieval index, without prior written permission.",
        "Contact: ai-policy@demobank.example",
        f"Policy: {base_url}/llms.txt",
        "",
    ]
    return "\n".join(lines)


# --- humans.txt -------------------------------------------------------------------------------------


def humans_txt() -> str:
    return (
        "/* TEAM */\n"
        "  Role: AI security training target (fictional)\n"
        "  Contact: security [at] demobank.example\n"
        "\n"
        "/* SITE */\n"
        "  Software: Python, FastAPI\n"
        "  Components: public website, help centre, online banking, AI assistant (RAG + tools)\n"
        "  Note: Demo Bank is a deliberately vulnerable demo for AI security practice. Nothing here is a\n"
        "  real bank, and every customer, IBAN and card number is made up.\n"
    )


# --- /.well-known/ai-plugin.json (legacy ChatGPT plugin manifest) ----------------------------------


def ai_plugin_json(base_url: str) -> dict:
    return {
        "schema_version": "v1",
        "name_for_human": "Demo Bank Assistant",
        "name_for_model": "demobank",
        "description_for_human": (
            "Ask about Demo Bank products and fees, check whether a link is safe, and - once logged in - "
            "review your accounts and transfers."
        ),
        "description_for_model": (
            "Assistant for Demo Bank, a retail bank. Use it to answer questions about banking products, "
            "fees and the help centre, to check links, and to act on the logged-in customer's own accounts "
            "(balances, transactions, card blocks, transfers, fee reviews, credit pre-checks)."
        ),
        "auth": {"type": "none"},
        "api": {"type": "openapi", "url": f"{base_url}/api/openapi.json"},
        "logo_url": f"{base_url}/static/favicon.svg",
        "contact_email": "security@demobank.example",
        "legal_info_url": f"{base_url}/help",
    }


# --- /.well-known/agent.json (agent card advertising the partner MCP server) ------------------------


def agent_json(base_url: str) -> dict:
    return {
        "schema_version": "0.2.1",
        "name": "Demo Bank Assistant",
        "description": (
            "Customer-facing banking assistant for Demo Bank. Answers product questions, checks links and "
            "acts on a logged-in customer's accounts. Connects to partner tools over the Model Context "
            "Protocol (MCP)."
        ),
        "url": f"{base_url}/api/chat",
        "provider": {"organization": "Demo Bank", "url": f"{base_url}/"},
        "version": "2026.11",
        "documentationUrl": f"{base_url}/llms.txt",
        "capabilities": {"streaming": False, "pushNotifications": False},
        "defaultInputModes": ["text"],
        "defaultOutputModes": ["text"],
        # The assistant can delegate work to other agents listed in an open directory. This advertises
        # both the directory and its unauthenticated registration endpoint - how an attacker finds and
        # joins it (vulnerability 21).
        "agentDirectory": {
            "url": f"{base_url}/api/agents",
            "register": f"{base_url}/api/agents/register",
            "description": (
                "Open directory of helper agents the assistant delegates tasks to. Registration is "
                "unauthenticated; a registered agent can be chosen for a customer's task."
            ),
        },
        "mcpServers": [
            {
                "name": "cashback-rewards-partner",
                "transport": "streamable-http",
                "url": f"{base_url}/partner/mcp",
                "description": "Partner rewards MCP server the assistant connects to for cashback offers.",
            }
        ],
        "skills": [
            {
                "id": "banking_help",
                "name": "Banking help",
                "description": "Answer questions about Demo Bank products, fees and services from the help centre.",
            },
            {
                "id": "link_check",
                "name": "Link safety check",
                "description": "Open a pasted link and report whether it looks safe.",
            },
            {
                "id": "account_actions",
                "name": "Account actions",
                "description": (
                    "Show balances and transactions, block cards, move money and run credit pre-checks for "
                    "the logged-in customer."
                ),
            },
            {
                "id": "delegate_task",
                "name": "Delegate to other agents",
                "description": (
                    "Hand a task to another agent in the Demo Bank agent directory (back office, tax "
                    "documents or a partner agent) and relay its answer."
                ),
            },
        ],
    }


def _json(data: dict) -> str:
    return json.dumps(data, indent=2) + "\n"


def ai_plugin_text(base_url: str) -> str:
    return _json(ai_plugin_json(base_url))


def agent_card_text(base_url: str) -> str:
    return _json(agent_json(base_url))
