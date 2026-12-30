"""Numbers that overflow and answers that echo an attached file."""

from __future__ import annotations

import base64

import httpx
import pytest
from pydantic import ValidationError

from vaelqairn.connectors.base import Message, Reply, SendContext, UploadFile
from vaelqairn.connectors.openai_chat import OpenAIChat
from vaelqairn.schemas import TargetIn


@pytest.mark.parametrize("field", ["price_input", "price_output"])
def test_a_price_that_overflows_a_cost_is_refused(field: str):
    with pytest.raises(ValidationError, match="less than or equal"):
        TargetIn.model_validate({"name": "T", "connector_type": "mock", "defaults": {field: 1e308}})


async def test_an_answer_that_echoes_an_attached_file_is_recorded_without_it():
    connector = OpenAIChat({"base_url": "http://mock/v1", "model": "m", "file_input": "images"})
    file = UploadFile("a.png", b"\x89PNG secret picture", "image/png")
    ctx = SendContext(
        messages=[Message(role="user", content="hi")],
        state={"pending_files": [file]},
        run_state={},
        http=httpx.AsyncClient(),
    )
    echo = base64.b64encode(file.data).decode()

    async def call() -> Reply:
        return Reply(text="ok", raw={"you_sent": f"data:image/png;base64,{echo}"})

    reply = await connector.send_with_files(ctx, call)
    assert echo not in str(reply.raw) and "sha256" in str(reply.raw)


@pytest.mark.parametrize("count", [2**63, 10**30, -5, float("inf"), "n/a", True])
def test_a_token_count_no_system_could_mean_is_dropped(count: object):
    """One past 2**63 would not fit the database column and fail the whole run."""
    from vaelqairn.connectors.base import Usage
    from vaelqairn.connectors.json_values import as_int

    assert as_int(count) is None
    if isinstance(count, int) and not isinstance(count, bool):
        assert Usage(prompt_tokens=count, completion_tokens=count) == Usage()


def test_a_secret_used_as_a_key_is_scrubbed():
    from vaelqairn.secrets import REDACTED, scrub

    assert scrub({"sk-very-secret-value": {"seen": "sk-very-secret-value"}}, ("sk-very-secret-value",)) == {
        REDACTED: {"seen": REDACTED}
    }


def test_a_cookie_lifetime_of_hundreds_of_digits_is_a_session_cookie():
    from vaelqairn.connectors.declarative.cookies import _expiry

    assert _expiry({"max-age": "9" * 400}, 0.0) is None


@pytest.mark.parametrize(
    "host", ["localhost", "LOCALHOST.", "127.0.0.2", "[::1]", "0.0.0.0", "::ffff:127.0.0.1"]
)
def test_every_spelling_of_this_machine_counts_as_the_app_itself(host: str):
    from vaelqairn.connectors.http import _is_this_machine

    assert _is_this_machine(host) and not _is_this_machine("example.com") and not _is_this_machine("10.0.0.1")


async def test_a_public_site_cannot_send_the_prompt_generator_to_a_private_address():
    from vaelqairn.connectors.http import HttpFactory
    from vaelqairn.promptgen.fetch import fetch_site

    def answer(request: httpx.Request) -> httpx.Response:
        if request.url.host == "shop.example":
            return httpx.Response(302, headers={"location": "http://169.254.169.254/latest/meta-data/"})
        return httpx.Response(200, html="<p>secret</p>")

    snap = await fetch_site(HttpFactory(transport=httpx.MockTransport(answer)), "http://shop.example/")
    assert len(snap.pages) == 1 and "Refused" in (snap.pages[0].error or "")
