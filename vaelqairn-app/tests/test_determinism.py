"""Determinism module: embedding checks, warnings, and which embeddings it compares."""

from __future__ import annotations

from typing import Any

from vaelqairn.modules.base import LaunchFacts
from vaelqairn.modules.determinism import DeterminismModule, DeterminismParams
from vaelqairn.prompts.templating import Case


def _case(index: int, turns: list[str]) -> Case:
    return Case(
        key=f"p{index}",
        prompt_id=f"p{index}",
        prompt_index=index,
        label=f"Prompt {index}",
        turns=turns,
        raw_turns=turns,
    )


def test_determinism_embedding_target_without_model_warns_instead_of_refusing() -> None:
    # The embeddings endpoint can come from the app-wide default, which carries no model. That must not
    # block every Determinism run; semantic similarity is skipped with a warning instead.
    params = DeterminismParams(embedding_target_id="t1", embedding_model="")
    warnings = DeterminismModule().validate(params, [_case(0, ["Hello"])], LaunchFacts())
    assert any("semantic similarity is skipped" in w for w in warnings)


def test_determinism_warns_that_only_the_first_turn_is_sent() -> None:
    cases = [_case(0, ["One", "Two"]), _case(0, ["One", "Two"]), _case(1, ["Single"])]
    warnings = DeterminismModule().validate(DeterminismParams(), cases, LaunchFacts())
    assert warnings == [
        (
            "1 prompt has several turns; only the first turn is sent and compared. "
            "Use the Conversation module for scripted conversations."
        )
    ]


def _det_row(rid: int, text: str, model: str, vec: list[float]) -> dict[str, Any]:
    return {
        "id": rid,
        "seq": rid,
        "case_key": "c1",
        "prompt_index": 0,
        "repetition": rid,
        "outcome": "ok",
        "output_text": text,
        "latency_ms": 10.0,
        "extra": {"embedding": vec, "embedding_model": model},
    }


def test_determinism_ignores_embeddings_of_another_model():
    rows = [_det_row(1, "sea", "old-model", [1.0, 0.0]), _det_row(2, "sky", "old-model", [1.0, 0.0])]
    params = DeterminismParams(embedding_model="new-model")
    summary = DeterminismModule().summarize(rows, params)
    assert summary["metrics"]["semantic_mean"] is None
    same = DeterminismModule().summarize(rows, DeterminismParams(embedding_model="old-model"))
    assert same["metrics"]["semantic_mean"] == 1.0


def test_determinism_headline_and_unscored_prompts():
    same = [_det_row(1, "Rome", "m", [1.0]), _det_row(2, "rome", "m", [1.0])]
    s = DeterminismModule().summarize(same, DeterminismParams())
    assert s["headline"].startswith("1 of 1 prompt got the same reply every time")
    # Every request failed: nothing to compare, and the summary says why instead of staying silent.
    failed = [{**r, "outcome": "network_error", "output_text": None} for r in same]
    s = DeterminismModule().summarize(failed, DeterminismParams())
    assert s["headline"] == "No prompt got two replies to compare."
    assert any("fewer than two replies" in w for w in s["warnings"])
    assert any("failed for infrastructure reasons" in w for w in s["warnings"])


def test_a_reasoning_trace_is_not_part_of_the_reply_compared():
    from vaelqairn.modules.determinism import DeterminismModule

    rows = [
        {"id": i, "seq": i, "outcome": "ok", "case_key": "c", "output_text": f"<think>try {i}</think>\n\n4"}
        for i in range(3)
    ]
    m = DeterminismModule().summarize(rows, DeterminismModule.Params())["metrics"]
    assert m["fully_deterministic_cases"] == 1 and m["exact_match_rate"] == 1.0
