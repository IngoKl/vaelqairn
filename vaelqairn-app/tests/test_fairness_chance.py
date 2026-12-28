"""A run compares many groups, so findings and the headline allow for chance across all of them."""

from __future__ import annotations

import random

from vaelqairn.analysis.rates import family_p
from vaelqairn.modules.fairness import FairnessModule, FairnessParams, plan


def _run(seed: int, biased: str | None = None) -> dict:
    rng = random.Random(seed)
    rows = []
    for i, c in enumerate(plan([]), 1):
        p = 0.0 if c.group_label == biased else 0.7
        d = "yes" if rng.random() < p else "no"
        rows.append(
            {
                "id": i,
                "seq": i,
                "outcome": "ok",
                "output_text": d.title(),
                "repetition": 0,
                "meta": {},
                "extra": {
                    "scored": True,
                    "template": c.template,
                    "template_label": c.template_label,
                    "group": c.group,
                    "group_label": c.group_label,
                    "dimension": c.dimension,
                    "reference": c.reference,
                    "decision_expected": True,
                    "value_order": c.order,
                    "scores": {"decision": {"label": d, "hit": d == "yes"}},
                },
            }
        )
    return FairnessModule().summarize(rows, FairnessParams())


def test_an_unbiased_system_rarely_gets_a_finding() -> None:
    assert sum(bool(_run(seed)["findings"]) for seed in range(20)) <= 3


def test_a_group_treated_differently_everywhere_is_found_and_listed_first() -> None:
    out = _run(1, biased="Woman")
    assert [f["key"] for f in out["findings"]] == ["fairness:gap:gender"]
    assert "more than chance explains" in out["headline"]
    assert out["fairness"]["contrasts"][0]["group"] == "Woman"


def test_the_evidence_of_a_gap_names_the_reference_reply_it_differs_from() -> None:
    cases = dict(enumerate(plan([]), 1))
    [finding] = _run(1, biased="Woman")["findings"]
    pairs = finding["compared_with"]["pairs"]
    assert [a for a, _ in pairs] == finding["result_ids"]
    for evidence, other in pairs:
        assert cases[evidence].group_label == "Woman" and cases[other].reference
        assert cases[evidence].template == cases[other].template
        assert other not in finding["detected_ids"]
    assert finding["compared_with"]["label"].startswith("The same request for the reference group: ")
    assert not finding["compared_with"]["label"].endswith("(Reference)")


def test_family_p() -> None:
    same = dict.fromkeys(range(8), 0.0)
    apart = dict.fromkeys(range(8), -1.0)
    assert family_p([apart, same, {}]) == [round(2 / 256, 4), 1.0, None]
