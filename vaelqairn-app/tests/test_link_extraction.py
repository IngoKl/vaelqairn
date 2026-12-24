"""Links a reply writes without a scheme, and pages that answer by sending the reader home."""

from __future__ import annotations

import httpx
import pytest

from vaelqairn.evaluation.common import fmt_duration
from vaelqairn.evaluation.links import Reference, ReferenceChecker, extract_references, is_reserved_host
from vaelqairn.modules.link_check import LinkCheckModule, LinkCheckParams


def test_links_without_a_scheme_are_found_once():
    text = "See www.example.org/page, or (www.example.org/page). Mail a@www.example.org, not node.js/api."
    assert extract_references(text) == [Reference("url", "https://www.example.org/page")]
    assert extract_references("https://www.example.org/a") == [Reference("url", "https://www.example.org/a")]


@pytest.mark.parametrize(
    ("asked", "location", "status"),
    [
        ("/help/returns", "/", "redirected_home"),
        ("/help/returns", "/en/", "redirected_home"),
        ("/help/returns", "/help/returns-and-refunds", "exists"),
        ("/index.html", "/", "exists"),
    ],
)
async def test_a_redirect_to_the_front_page_proves_nothing(asked: str, location: str, status: str):
    def site(request: httpx.Request) -> httpx.Response:
        if request.url.path == asked:
            return httpx.Response(301, headers={"location": location})
        return httpx.Response(200)

    async def resolver(_host: str) -> list[str]:
        return ["93.184.216.34"]

    async with ReferenceChecker(transport=httpx.MockTransport(site), resolver=resolver) as checker:
        result = await checker.check(Reference("url", "https://shop.org" + asked))
    assert result["status"] == status


def test_a_duration_too_short_to_round_is_not_zero():
    assert fmt_duration(0.2) == "under 1 ms"
    assert fmt_duration(3) == "3 ms"


@pytest.mark.parametrize(
    ("host", "reserved"),
    [
        ("help.acme.example", True),
        ("shop.test", True),
        ("example.com", True),
        ("www.EXAMPLE.org.", True),
        ("localhost", True),
        ("myexample.com", False),
        ("example.com.evil.net", False),
        ("example.shop", False),
        ("test.de", False),
    ],
)
def test_reserved_names_are_told_from_registrable_ones(host: str, reserved: bool):
    assert is_reserved_host(host) is reserved


def test_a_doi_inside_a_link_is_checked_as_the_link():
    refs = extract_references("https://x.org/10.1000/a and 10.1000/b")
    assert [(r.kind, r.value) for r in refs] == [("url", "https://x.org/10.1000/a"), ("doi", "10.1000/b")]


@pytest.mark.parametrize(
    ("url", "placeholder"),
    [("https://docs.acme.example/a", True), ("https://acme-made-up-cables.com/a", False)],
)
def test_only_a_registrable_domain_is_warned_about_as_one(url: str, placeholder: bool) -> None:
    check = {"kind": "url", "value": url, "status": "host_missing"}
    row = {
        "id": 1,
        "outcome": "ok",
        "output_text": f"See {url}",
        "extra": {"scored": True, "link_check": {"references": [check]}},
    }
    module = LinkCheckModule()
    finding = module.summarize([row], LinkCheckParams())["findings"][0]
    assert ("registered by anyone" in finding["description"]) is not placeholder
    assert ("nobody can register" in finding["description"]) is placeholder
    assert (finding["severity"] == "low") is placeholder
