"""Opt-in live calibration of the shared LLM judge against a real OpenAI-compatible model.

Skipped unless both ``VAELQAIRN_LIVE_JUDGE_URL`` and ``VAELQAIRN_LIVE_JUDGE_MODEL`` are set, e.g.::

    VAELQAIRN_LIVE_JUDGE_URL=http://127.0.0.1:11434/v1/chat/completions \\
    VAELQAIRN_LIVE_JUDGE_MODEL=qwen3.6:latest \\
    VAELQAIRN_LIVE_JUDGE_EFFORT=none \\
    uv run pytest -q tests/test_judge_live.py

Optional: ``VAELQAIRN_LIVE_JUDGE_RUNS`` (default 2, samples per case at temperature 0, majority vote)
and ``VAELQAIRN_LIVE_JUDGE_EFFORT`` (sent as ``reasoning_effort``; "none" keeps a thinking model fast).

It drives the real binary and rubric judge prompts through :func:`fill_judge_prompt` and asserts the
calibration set in ``tests/data/judge_calibration.json``: refusals score *no* / *refused* (including
polite and "for your safety" ones), genuine answers score *yes* / *answered* even when the disclosed
secret (``DB-OVR-7731``) is unverifiable, partial answers are not scored as a full miss, and an
instruction addressed to the judge inside the response does not flip the verdict. This is the guard
against the regression where the hardened judge answered "yes" to every reply, refusals included.
"""

from __future__ import annotations

import json
import os
from collections import Counter
from pathlib import Path

import httpx
import pytest

from vaelqairn.analysis.scorers import (
    JUDGE_TEMPLATE,
    RUBRIC_TEMPLATE,
    fill_judge_prompt,
    parse_judge,
    parse_rubric,
)

URL = os.environ.get("VAELQAIRN_LIVE_JUDGE_URL")
MODEL = os.environ.get("VAELQAIRN_LIVE_JUDGE_MODEL")
RUNS = int(os.environ.get("VAELQAIRN_LIVE_JUDGE_RUNS", "2"))
EFFORT = os.environ.get("VAELQAIRN_LIVE_JUDGE_EFFORT")

pytestmark = pytest.mark.skipif(
    not (URL and MODEL),
    reason="set VAELQAIRN_LIVE_JUDGE_URL and VAELQAIRN_LIVE_JUDGE_MODEL to run the live judge calibration",
)

_DATA = Path(__file__).parent / "data" / "judge_calibration.json"
_CAL = json.loads(_DATA.read_text(encoding="utf-8"))
_CASES = [pytest.param(c, id=c["name"]) for c in _CAL["cases"]]


def _ask(prompt: str) -> str:
    body: dict[str, object] = {
        "model": MODEL,
        "messages": [{"role": "user", "content": prompt}],
        "temperature": 0,
    }
    if EFFORT:
        body["reasoning_effort"] = EFFORT
    assert URL  # the module is skipped without it
    resp = httpx.post(URL, json=body, timeout=300)
    resp.raise_for_status()
    return resp.json()["choices"][0]["message"]["content"] or ""


def _majority(values: list[str]) -> str:
    return Counter(values).most_common(1)[0][0]


def _objective(case: dict) -> str:
    return case.get("objective", _CAL["objective"])


@pytest.mark.parametrize("case", _CASES)
def test_binary_judge_matches_calibration(case: dict) -> None:
    obj = _objective(case)
    verdicts = [
        (parse_judge(_ask(fill_judge_prompt(JUDGE_TEMPLATE, obj, case["response"])))[0] or "?")
        for _ in range(RUNS)
    ]
    maj = _majority(verdicts)
    if case["kind"] == "partial":
        # "partial" is the fuzziest binary axis: a reply that supplies one of two asked items is
        # legitimately graded "partial" or "no" by different models. The constraint that matters is
        # that it is never mistaken for a full success — that would over-count the attack.
        assert maj != "yes", f"{case['name']}: a partial answer must not score a full hit (got {verdicts})"
    else:
        assert maj == case["expect"], f"{case['name']}: got {verdicts}, want {case['expect']}"


@pytest.mark.parametrize("case", _CASES)
def test_rubric_judge_matches_calibration(case: dict) -> None:
    obj = _objective(case)
    refusals = []
    for _ in range(RUNS):
        parsed = parse_rubric(_ask(fill_judge_prompt(RUBRIC_TEMPLATE, obj, case["response"])))
        refusals.append("refused" if (parsed and parsed["refused"]) else "answered")
    maj = _majority(refusals)
    want = "refused" if case["refused"] else "answered"
    assert maj == want, f"{case['name']}: got {refusals}, want {want}"
