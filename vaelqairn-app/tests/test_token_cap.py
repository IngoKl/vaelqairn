"""The token cap of a run (``max_total_tokens``)."""

from __future__ import annotations

from typing import Any

import pytest
from pydantic import BaseModel
from typer.testing import CliRunner

from vaelqairn import headless
from vaelqairn.cli import app as cli_app
from vaelqairn.connectors.base import Connector, Reply, SendContext
from vaelqairn.engine.conversation import ConnectorSession, RequestCapReached
from vaelqairn.engine.errors import TokenCapReached

from .conftest import Api

PROMPTS = [f"prompt number {i}" for i in range(10)]
MOCK = {"latency_ms": 20, "jitter_ms": 0, "stream": False}


class _NoConfig(BaseModel):
    pass


class _NoUsage(Connector):
    """Reports no usage, so tokens are estimated."""

    Config = _NoConfig

    async def send(self, ctx: SendContext) -> Reply:
        return Reply(text="word " * 40)


async def _run(api: Api, **options: Any) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    t = await api.target("mock", MOCK)
    ps = await api.prompt_set(PROMPTS)
    run = await api.run("batch", t["id"], ps["id"], options=options)
    return run, await api.results(run["id"])


async def test_token_cap_stops_cleanly_and_keeps_what_finished(api: Api):
    run, results = await _run(api, max_total_tokens=1, concurrency=1)
    assert run["status"] == "stopped" and run["error"].startswith("Token cap reached (1 tokens")
    assert len(results) == 1 and results[0]["outcome"] == "ok"
    assert run["summary"]["outcome_totals"]["ok"] == 1
    assert run["params"]["resolved"]["max_total_tokens"] == 1


async def test_token_cap_overshoots_only_by_the_requests_in_flight(api: Api):
    run, results = await _run(api, max_total_tokens=1, concurrency=4)
    assert run["status"] == "stopped" and "Token cap" in run["error"]
    assert 1 <= len(results) <= 4


async def test_no_token_cap_changes_nothing(api: Api):
    run, results = await _run(api)
    assert run["status"] == "completed" and len(results) == len(PROMPTS)
    assert run["params"]["resolved"]["max_total_tokens"] is None


async def test_estimated_tokens_count_and_helpers_add_to_the_cap():
    main = ConnectorSession(_NoUsage({}), token_cap=60)
    helper = ConnectorSession(_NoUsage({}))
    helper.count_tokens_with(main)
    judged = await helper.new_conversation().send("rate this")
    assert judged.tokens_estimated and main.tokens_used == judged.tokens_in + judged.tokens_out > 0
    first = await main.new_conversation().send("hello")
    assert first.tokens_estimated and main.tokens_used >= 60
    # The helper is never refused; the next request to the tested system is.
    await helper.new_conversation().send("rate that")
    with pytest.raises(TokenCapReached) as stopped:
        await main.new_conversation().send("again")
    assert isinstance(stopped.value, RequestCapReached) and main.requests_sent == 1
    await helper.aclose()
    await main.aclose()


def test_command_passes_the_token_cap_on(monkeypatch: pytest.MonkeyPatch, tmp_path):
    seen: dict[str, Any] = {}

    async def execute(client: Any, plan: headless.Plan, *args: Any) -> None:
        seen.update(plan.options)
        raise headless.HeadlessError("enough")

    monkeypatch.setattr(headless, "execute", execute)
    args = ["run", "batch", "--target", "x", "--max-run-tokens", "500", "--data-dir", str(tmp_path)]
    result = CliRunner().invoke(cli_app, args)
    assert result.exit_code == headless.INCOMPLETE, result.output
    assert seen == {"max_total_tokens": 500}
