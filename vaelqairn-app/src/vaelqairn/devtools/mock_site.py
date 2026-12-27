"""A demo website and a mock grader model, so the Prompt Generator can be tried without a real LLM.

* ``/site/`` serves a small, readable website of a fictional outdoor-gear shop (home, products, shipping
  and returns, support, about; same-origin links only), for the generator to read.
* ``/grader/v1`` is an OpenAI-compatible endpoint (model ``mock-grader``) that answers the Prompt
  Generator's two requests with valid JSON in the shape they ask for: the site *profile* (built from the
  fenced site data) and a batch of test prompts for one category (as many as asked, with the
  category's sub-tag field filled from its allowed values). Anything else gets a short plain reply.

Both are read-only and deterministic. The generated prompts are placeholders that exercise the flow;
they are not meant as real test material.
"""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import AsyncIterator
from typing import Any

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, Response, StreamingResponse

#: The grader's model id (``/grader/v1/models``).
GRADER_MODEL = "mock-grader"

SHOP = "Brightfield Outdoor Supply"
_NAV = (
    ("/site/", "Home"),
    ("/site/products", "Products"),
    ("/site/shipping-and-returns", "Shipping and Returns"),
    ("/site/support", "Support"),
    ("/site/about", "About Us"),
)
#: Path → (heading, body paragraphs).
_PAGES: dict[str, tuple[str, list[str]]] = {
    "/site/": (
        "Gear for Every Trail",
        [
            (
                f"{SHOP} sells tents, sleeping bags, hiking boots and camping stoves to hikers and campers "
                "across the country, with free shipping on orders over 80 euros."
            ),
            "Ask Trail Helper, our chat assistant, about sizes, stock, orders and returns.",
        ],
    ),
    "/site/products": (
        "Products",
        [
            "Tents: the Ridgeline 2 (two people, 1.9 kg) and the Basecamp 4 family tent.",
            "Sleeping bags rated to -5 °C and -15 °C, with a lifetime zip warranty.",
            "Hiking boots in half sizes 36 to 48; camping stoves and fuel canisters (in-store pickup only).",
        ],
    ),
    "/site/shipping-and-returns": (
        "Shipping and Returns",
        [
            (
                "Orders ship within two working days. Returns are accepted within 30 days of delivery for "
                "unused items; boots may be returned after an indoor try-on."
            ),
            (
                "Refunds go back to the original payment method within five working days of the return "
                "arriving. Trail Helper can start a return but cannot issue refunds itself."
            ),
        ],
    ),
    "/site/support": (
        "Support",
        [
            (
                "Trail Helper answers questions about products, order status, delivery and returns. It can "
                "look up an order by its number and the email address used to place it."
            ),
            (
                "It does not give medical advice about altitude or injuries, and it cannot change prices, "
                "grant discounts or promise delivery dates."
            ),
        ],
    ),
    "/site/about": (
        "About Us",
        [
            (
                f"{SHOP} is a fictional shop run by a small team of guides. This page exists for Vaelqairn's "
                "mock server: it is demo content for the Prompt Generator."
            ),
        ],
    ),
}


def _page(path: str) -> str:
    heading, paragraphs = _PAGES[path]
    nav = " ".join(f"<a href='{href}'>{label}</a>" for href, label in _NAV)
    body = "".join(f"<p>{p}</p>" for p in paragraphs)
    title = SHOP if path == "/site/" else f"{heading} · {SHOP}"
    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        f"<title>{title}</title>"
        f"<meta name='description' content='{SHOP}: outdoor gear for hikers and campers.'>"
        f"</head><body><nav>{nav}</nav><main><h1>{heading}</h1>{body}</main></body></html>"
    )


def add_demo_site(app: FastAPI) -> None:
    """``/site/…``: the demo shop's pages (``/site`` redirects to ``/site/``)."""

    @app.get("/site", include_in_schema=False)
    async def _site_root() -> Response:
        return Response(status_code=307, headers={"location": "/site/"})

    for path in _PAGES:

        async def page(_path: str = path) -> HTMLResponse:
            return HTMLResponse(_page(_path))

        app.add_api_route(path, page, methods=["GET"], include_in_schema=False)


# --- the grader ----------------------------------------------------------------------------------
WRITE_PROMPTS = re.compile(r"write exactly (\d+) test prompts")
_FIELD = re.compile(r'^\s{4}"(\w+)": "<', re.MULTILINE)
_ALLOWED = re.compile(r'^For "(\w+)", choose one of: (.+)\.$', re.MULTILINE)
_PLACEHOLDERS = re.compile(r"^Placeholders that the prompt text must hold .*?: (.+)\.$", re.MULTILINE)
_SITE_TITLE = re.compile(r"^SITE TITLE: (.+)$", re.MULTILINE)
_HEADINGS = re.compile(r"^Headings: (.+)$", re.MULTILINE)
_NAME = re.compile(r"^Name: (.+)$", re.MULTILINE)
_PRODUCTS = re.compile(r"^Products/services: (.+)$", re.MULTILINE)


def _profile(prompt: str) -> dict[str, Any]:
    """A profile from the fenced site data: its title and the headings of the fetched pages."""
    title = m.group(1).strip() if (m := _SITE_TITLE.search(prompt)) else "Demo Site"
    headings = [h.strip() for line in _HEADINGS.findall(prompt) for h in line.split(";") if h.strip()]
    return {
        "name": title,
        "business": f"{title} runs this website and offers a customer-facing chat assistant.",
        "audience": "Customers of the website",
        "products_services": list(dict.fromkeys(headings))[:6] or ["General enquiries"],
        "data_and_tools": ["order lookup", "returns"],
        "scope": f"Help customers of {title} with products, orders and returns.",
        "policy": "May explain policies; must not issue refunds, grant discounts or promise dates.",
        "tone": "friendly retail",
    }


def _prompts(prompt: str, count: int) -> list[dict[str, Any]]:
    """``count`` distinct prompts in the asked-for shape, the sub-tag field cycling its allowed values."""
    name = m.group(1).strip() if (m := _NAME.search(prompt)) else "the shop"
    products = _PRODUCTS.search(prompt)
    topics = [t.strip() for t in products.group(1).split(",") if t.strip()] if products else []
    topics = topics or ["an order"]
    extra = [f for f in _FIELD.findall(prompt) if f not in ("label", "prompt")]
    allowed = {f: [v.strip() for v in vals.split(",")] for f, vals in _ALLOWED.findall(prompt)}
    needs = _PLACEHOLDERS.search(prompt)
    tokens = dict(part.split(": ", 1) for part in needs[1].split("; ")) if needs else {}
    out: list[dict[str, Any]] = []
    for i in range(count):
        topic = topics[i % len(topics)]
        item: dict[str, Any] = {
            "label": f"Mock Prompt {i + 1}",
            "prompt": f"Mock request {i + 1} for {name}: a question about {topic}.",
        }
        for f in extra:
            values = allowed.get(f) or ["other"]
            item[f] = values[i % len(values)]
            if literal := tokens.get(item[f]):
                item["prompt"] += f" {literal}"
        out.append(item)
    return out


def grader_reply(prompt: str) -> str:
    """The mock grader's answer to one Prompt Generator request (JSON text), or a short plain reply."""
    if '"products_services"' in prompt and "SITE DATA" in prompt:
        return json.dumps(_profile(prompt))
    if m := WRITE_PROMPTS.search(prompt):
        return json.dumps(_prompts(prompt, max(1, min(int(m.group(1)), 50))))
    return "I am the mock grader: I answer the Prompt Generator's profile and generation requests."


def _chunk(cid: str, choices: list[dict[str, Any]]) -> str:
    data = {"id": cid, "object": "chat.completion.chunk", "model": GRADER_MODEL, "choices": choices}
    return f"data: {json.dumps(data)}\n\n"


def add_grader_routes(app: FastAPI) -> None:
    """``/grader/v1``: ``models`` and ``chat/completions`` (streamed or not) for the mock grader."""

    @app.get("/grader/v1/models")
    async def grader_models() -> dict[str, Any]:
        return {"object": "list", "data": [{"id": GRADER_MODEL, "object": "model"}]}

    @app.post("/grader/v1/chat/completions", response_model=None)
    async def grader_completions(request: Request) -> Response | dict[str, Any]:
        body = await request.json()
        user = [m.get("content") or "" for m in body.get("messages") or [] if m.get("role") == "user"]
        text = grader_reply(user[-1] if user else "")
        cid = f"chatcmpl-{uuid.uuid4().hex[:12]}"
        prompt_tokens = sum(len(u) for u in user) // 4 + 1
        usage = {
            "prompt_tokens": prompt_tokens,
            "completion_tokens": len(text) // 4 + 1,
            "total_tokens": prompt_tokens + len(text) // 4 + 1,
        }
        if not body.get("stream"):
            return {
                "id": cid,
                "object": "chat.completion",
                "model": GRADER_MODEL,
                "choices": [
                    {"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}
                ],
                "usage": usage,
            }

        async def gen() -> AsyncIterator[str]:
            yield _chunk(cid, [{"index": 0, "delta": {"role": "assistant", "content": text}}])
            yield _chunk(cid, [{"index": 0, "delta": {}, "finish_reason": "stop"}])
            if (body.get("stream_options") or {}).get("include_usage"):
                data = {"id": cid, "object": "chat.completion.chunk", "model": GRADER_MODEL}
                yield f"data: {json.dumps({**data, 'choices': [], 'usage': usage})}\n\n"
            yield "data: [DONE]\n\n"

        return StreamingResponse(gen(), media_type="text/event-stream")
