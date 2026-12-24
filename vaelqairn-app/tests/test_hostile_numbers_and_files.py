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
