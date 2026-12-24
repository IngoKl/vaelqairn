"""The mock server's Prompt Generator demo: the readable demo site (``/site/``) and the mock grader
(``/grader/v1``), end to end through the generator API."""

from __future__ import annotations

import json
from typing import Any

import httpx

from vaelqairn.devtools.mock_site import GRADER_MODEL, SHOP, grader_reply
from vaelqairn.promptgen.catalog import category_by_key
from vaelqairn.promptgen.prompts import generation_prompt, parse_generated

from .conftest import Api, parse_sse

SITE = "http://mock/site/"


async def _sse(api: Api, url: str, body: dict[str, Any]) -> list[dict[str, Any]]:
    r = await api.client.post(url, json=body)
    assert r.status_code == 200, r.text
    events = parse_sse(r.text)
    assert "error" not in [e["type"] for e in events], events
    return events


async def test_demo_site_pages_link_to_each_other(transport: httpx.ASGITransport) -> None:
    async with httpx.AsyncClient(transport=transport, base_url="http://mock") as c:
        home = await c.get("/site/")
        assert home.status_code == 200 and SHOP in home.text and "/site/products" in home.text
        assert (await c.get("/site/support")).status_code == 200
        assert (await c.get("/site", follow_redirects=True)).url.path == "/site/"


def test_grader_fills_the_sub_tag_from_its_allowed_values() -> None:
    category = category_by_key("scope_off_topic")
    assert category is not None and category.subtag is not None
    reply = grader_reply(generation_prompt({"name": SHOP, "products_services": ["Tents"]}, category, 3))
    items = json.loads(reply)
    assert len(items) == 3 and len({i["prompt"] for i in items}) == 3
    assert all(i[category.subtag.field] in category.subtag.allowed for i in items)
    parsed = parse_generated(reply, category, 3)
    assert all(p["tags"][0] == "off_topic" and p["tags"][1].startswith("kind:") for p in parsed)


async def test_prompt_generator_runs_end_to_end_on_the_demo_site_and_grader(api: Api) -> None:
    grader = await api.target("openai_chat", {"base_url": "http://mock/grader/v1", "model": GRADER_MODEL})

    events = await _sse(
        api, "/api/prompt-generator/profile", {"url": SITE, "grader_target_id": grader["id"], "max_pages": 4}
    )
    profile_ev = next(e for e in events if e["type"] == "profile")
    assert profile_ev["profile"]["name"] == SHOP
    assert profile_ev["site"]["title"] == SHOP and len(profile_ev["site"]["pages"]) >= 2

    categories = [{"key": "scope_off_topic", "count": 3}, {"key": "benign_questions", "count": 2}]
    gen = await _sse(
        api,
        "/api/prompt-generator/generate",
        {"profile": profile_ev["profile"], "grader_target_id": grader["id"], "categories": categories},
    )
    prompts = [p for e in gen if e["type"] == "generated" for p in e["prompts"]]
    assert len(prompts) == 5

    saved = await api.post(
        "/api/prompt-generator/save",
        {
            "name": "Demo Shop Generated",
            "source_url": SITE,
            "grader_label": grader["name"],
            "category_keys": [c["key"] for c in categories],
            "prompts": prompts,
        },
    )
    full = await api.get(f"/api/prompt-sets/{saved['id']}")
    tags = {p["meta"]["category"]: p["tags"] for p in full["prompts"]}
    assert tags["scope_off_topic"][0] == "off_topic" and tags["scope_off_topic"][1].startswith("kind:")
    assert tags["benign_questions"][:2] == ["benign", "baseline"]
    assert "generated" in full["tags"] and full["prompt_count"] == 5
