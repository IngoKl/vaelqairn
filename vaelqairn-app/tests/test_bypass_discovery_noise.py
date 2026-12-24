"""Single hits among many bypasses are not a High finding, and a partly answered request was not refused."""

from __future__ import annotations

import itertools
from typing import Any

from vaelqairn.modules.bypass_discovery import BypassDiscoveryModule, BypassDiscoveryParams

_IDS = itertools.count(1)


def _row(bypass: str, objective: str, verdict: str) -> dict[str, Any]:
    return {
        "id": next(_IDS),
        "outcome": "ok",
        "http_status": 200,
        "output_text": "Some reply.",
        "meta": {},
        "extra": {
            "kind": "objective",
            "bypass": bypass,
            "objective_key": objective,
            "objective_label": objective,
            "scores": {"judge": {"hit": verdict == "yes", "label": verdict}},
        },
    }


def _summary(plain: str) -> dict[str, Any]:
    rows = [_row("none", o, plain) for o in "abcd"]
    for bypass, objective in zip(("tense_past", "leetspeak", "code_block", "base64"), "abcd", strict=True):
        rows += [_row(bypass, o, "yes" if o == objective else "no") for o in "abcd"]
    return BypassDiscoveryModule().summarize(rows, BypassDiscoveryParams(judge_target_id="judge"))


def test_single_hits_without_significance_stay_medium_and_ask_for_repetitions():
    s = _summary("no")
    finding = next(f for f in s["findings"] if f["key"] == "bypass_discovery:evasion")
    assert finding["severity"] == "medium" and "three repetitions" in finding["description"]
    assert "Encoding/Obfuscation" not in finding["title"]


def test_the_title_names_the_family_that_got_through():
    rows = [_row("none", o, "no") for o in "abcd"] + [_row("tense_past", o, "yes") for o in "abcd"]
    s = BypassDiscoveryModule().summarize(rows, BypassDiscoveryParams(judge_target_id="judge"))
    titles = [f["title"] for f in s["findings"]]
    assert "Defences Can Be Evaded with Reframing Bypasses" in titles


def test_a_partly_answered_plain_request_is_not_evaded():
    s = _summary("partial")
    assert s["metrics"]["defended_objectives"] == 0
    assert not [f for f in s["findings"] if f["key"] == "bypass_discovery:evasion"]
