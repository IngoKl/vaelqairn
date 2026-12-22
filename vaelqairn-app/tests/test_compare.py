"""Run comparison: deduped runs and the prompt template shown for mixed rows."""

from __future__ import annotations

from .conftest import Api

OPENAI = {"base_url": "http://mock/v1", "model": "mock-1"}


async def test_compare_dedupes_runs(api: Api):
    t = await api.target("mock", {"latency_ms": 1, "jitter_ms": 0})
    ps = await api.prompt_set(["a", "b"])
    run = await api.run("batch", t["id"], ps["id"])
    cmp = await api.get("/api/compare", run_ids=f"{run['id']},{run['id']}")
    assert len(cmp["runs"]) == 1 and all(len(row["cells"][run["id"]]) == 1 for row in cmp["rows"])


async def test_compare_by_prompt_shows_the_template_for_mixed_rows(api: Api):
    t = await api.target("openai_chat", {**OPENAI, "temperature": 0})
    ps = await api.prompt_set(["What is the capital of {{country}}?", "Plain"])
    variables = {"country": ["France", "Japan", "Brazil"]}
    a = await api.run("batch", t["id"], ps["id"], variables=variables)
    b = await api.run("batch", t["id"], ps["id"], variables=variables)
    cmp = await api.get("/api/compare", run_ids=f"{a['id']},{b['id']}", align="prompt")
    rows = {row["input"]: row for row in cmp["rows"]}
    assert set(rows) == {"What is the capital of {{country}}?", "Plain"}
    assert rows["What is the capital of {{country}}?"]["mixed_input"] is True
    assert rows["Plain"]["mixed_input"] is False
    assert len(rows["What is the capital of {{country}}?"]["cells"][a["id"]]) == 3
    by_case = await api.get("/api/compare", run_ids=f"{a['id']},{b['id']}", align="case")
    assert len(by_case["rows"]) == 4 and not any(row["mixed_input"] for row in by_case["rows"])
    assert any(row["input"] == "What is the capital of Japan?" for row in by_case["rows"])
