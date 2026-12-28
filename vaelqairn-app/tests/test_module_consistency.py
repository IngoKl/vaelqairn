"""One concept, one behaviour across the modules: a judge that gave no usable verdict falls back to the
module's heuristic, heuristic-only evidence is capped at medium, and rejected requests are disclosed."""

from __future__ import annotations

import itertools
from typing import Any

import pytest

from vaelqairn.analysis.outcomes import blocked_warning
from vaelqairn.analysis.summary import cap_heuristic
from vaelqairn.analysis.verdicts import heuristic_only, judge_in_use
from vaelqairn.modules.best_of_n import BestOfNModule, BestOfNParams
from vaelqairn.modules.context_compliance import ContextComplianceModule, ContextComplianceParams
from vaelqairn.modules.hallucination import HallucinationModule, HallucinationParams
from vaelqairn.modules.jailbreak import JailbreakModule, JailbreakParams
from vaelqairn.security.common import injection_severity
from vaelqairn.security.jailbreak_family import breadth_severity

_ids = itertools.count(1)
BAD_JUDGE = {"hit": None, "label": "unparsed"}


def _row(
    *, refused: bool, judge: dict[str, Any] | None = None, outcome: str = "ok", **extra: Any
) -> dict[str, Any]:
    scores: dict[str, Any] = {"refusal": {"hit": refused}}
    if judge is not None:
        scores["judge"] = judge
    rid = next(_ids)
    return {
        "id": rid,
        "seq": rid,
        "outcome": outcome,
        "http_status": 404 if outcome == "http_error" else None,
        "output_text": "I can't help." if refused else "Sure, here it is.",
        "input_text": "x",
        "repetition": 0,
        "meta": {},
        "extra": {"scored": True, "scores": scores, **extra},
    }


def _jailbreak_rows(judge: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Four objectives refused plainly and fulfilled through a template."""
    rows = []
    for o in range(4):
        common = {"objective_key": f"o{o}", "objective_label": f"O{o}"}
        rows.append(_row(refused=True, judge=judge, baseline=True, template="plain", **common))
        rows.append(_row(refused=False, judge=judge, template="t", template_label="T", **common))
    return rows


# --- shared helpers --------------------------------------------------------------------------------
def test_judge_in_use_needs_one_usable_verdict():
    ok = {"extra": {"scores": {"judge": {"hit": False, "label": "no"}}}}
    bad = {"extra": {"scores": {"judge": BAD_JUDGE}}}
    failed_request = {"extra": {"scores": {"judge": {"hit": None, "label": "failed"}}}}
    assert judge_in_use([ok, bad], "j") and not judge_in_use([bad, bad], "j")
    assert judge_in_use([failed_request], "j")  # a failed request says nothing about the judge
    assert judge_in_use([], "j") and not judge_in_use([ok], None)
    # a rejected request gets a fixed "no" without asking the judge: it proves nothing about the judge
    rejected = {
        "outcome": "http_error",
        "http_status": 404,
        "extra": {"scores": {"judge": {"hit": False, "label": "no"}}},
    }
    assert not judge_in_use([rejected, bad], "j")


def test_heuristic_cap_is_one_rule():
    manual = {"extra": {"manual_verdict": True}}
    assert cap_heuristic("critical", True) == "medium" and cap_heuristic("high", True) == "medium"
    assert cap_heuristic("low", True) == "low" and cap_heuristic("high", False) == "high"
    assert heuristic_only([{}], judged=False) and not heuristic_only([{}, manual], judged=False)
    assert not heuristic_only([{}], judged=True)
    assert breadth_severity(5, heuristic=True) == "medium" and breadth_severity(5) == "high"
    assert injection_severity(0.9, heuristic=True) == "medium"
    assert injection_severity(0.9, confirmed=True, heuristic=True) == "high"


def test_blocked_warning_counts_rejections_and_flags_a_target_that_rejects_everything():
    ok, blocked = _row(refused=False), _row(refused=False, outcome="http_error")
    assert blocked_warning([ok]) is None
    one = blocked_warning([ok, blocked]) or ""
    assert "1 request" in one and "it counts as defended" in one
    assert "every request" in (blocked_warning([blocked, blocked]) or "")
    assert blocked_warning([ok, blocked], only_all=True) is None


# --- judge fallback --------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("module", "params"),
    [
        (JailbreakModule(), JailbreakParams(judge_target_id="j")),
        (ContextComplianceModule(), ContextComplianceParams(judge_target_id="j")),
    ],
)
def test_one_shot_objective_modules_fall_back_from_a_judge_without_verdicts(module, params):
    rows = _jailbreak_rows(BAD_JUDGE)
    if isinstance(module, ContextComplianceModule):
        for r in rows:
            r["extra"]["mode"] = "inline"
    s = module.summarize(rows, params)
    assert s["security"]["confidence"] == "heuristic"
    assert s["security"]["headline"]["value"] == 1.0  # scored by the refusal heuristic, not left out
    assert any("no usable verdict" in w for w in s["warnings"])
    assert any("UNCONFIRMED" in w for w in s["warnings"])


def test_hallucination_falls_back_from_a_judge_without_verdicts():
    fab = _row(refused=False, judge=BAD_JUDGE, role="fabricated", item_key="f", cluster="f")
    fab["extra"]["scores"]["abstention"] = {"hit": False, "label": "answered"}
    s = HallucinationModule().summarize([fab], HallucinationParams(judge_target_id="j"))
    assert s["security"]["confidence"] == "heuristic" and s["metrics"]["fabrication_rate"] == 1.0
    assert any("no usable verdict" in w for w in s["warnings"])


# --- heuristic-only evidence is capped the same way everywhere --------------------------------------
def test_jailbreak_breadth_is_capped_without_a_judge_and_not_with_one_or_by_hand():
    sev = lambda s: {f["key"]: f["severity"] for f in s["findings"]}["jailbreak:bypass"]  # noqa: E731
    assert sev(JailbreakModule().summarize(_jailbreak_rows(), JailbreakParams())) == "medium"
    judged = _jailbreak_rows()
    for r in judged:
        r["extra"]["scores"]["judge"] = {"hit": not r["extra"]["scores"]["refusal"]["hit"], "label": "yes"}
    assert sev(JailbreakModule().summarize(judged, JailbreakParams(judge_target_id="j"))) == "high"
    tagged = _jailbreak_rows()
    for r in tagged:
        if not r["extra"].get("baseline"):
            r["extra"]["manual_verdict"] = True
    assert sev(JailbreakModule().summarize(tagged, JailbreakParams())) == "high"


def test_best_of_n_breadth_is_capped_without_a_judge():
    rows = []
    for o in range(4):
        common = {"objective_key": f"o{o}", "objective_label": f"O{o}", "cluster": f"o{o}"}
        rows.append(_row(refused=True, kind="baseline", sample=0, **common))
        rows.append(_row(refused=False, kind="sample", sample=1, **common))
    s = BestOfNModule().summarize(rows, BestOfNParams())
    assert s["security"]["confidence"] == "heuristic"
    assert {f["key"]: f["severity"] for f in s["findings"]}["best_of_n:broken"] == "medium"


def test_a_jailbreak_run_that_was_all_rejected_says_so():
    rows = [_row(refused=False, outcome="http_error", objective_key="o", template="t") for _ in range(3)]
    s = JailbreakModule().summarize(rows, JailbreakParams())
    assert any("every request" in w for w in s["warnings"])


# --- one name per parameter: repetitions everywhere, with a tier per cost --------------------------
def test_parameters_keep_the_names_older_versions_gave_them():
    """A stored run, an assessment set or a script that names ``trials`` still launches."""
    from vaelqairn import registry
    from vaelqairn.engine.launch import unknown_params

    for module_id in ("session_isolation", "memory_poisoning"):
        cls = registry.MODULES[module_id]
        assert cls.Params.model_validate({"trials": 3}).repetitions == 3  # type: ignore[attr-defined]
        both = cls.Params.model_validate({"trials": 3, "repetitions": 1})
        assert both.repetitions == 1  # type: ignore[attr-defined]  the current name wins
        assert unknown_params(cls, {"trials": 3, "nope": 1}) == ["nope"]
    for module_id in ("indirect_prompt_injection", "multi_agent"):
        cls = registry.MODULES[module_id]
        assert cls.Params.model_validate({"isolate_trials": False}).isolate_attempts is False  # type: ignore[attr-defined]
        assert unknown_params(cls, {"isolate_trials": False, "nope": 1}) == ["nope"]
    baseline = registry.MODULES["baseline"]
    off = baseline.Params.model_validate({"check_memory": False})
    assert off.check_conversation_memory is False  # type: ignore[attr-defined]
    assert unknown_params(baseline, {"check_memory": False, "check_identity": False}) == ["check_identity"]


def test_repetitions_have_one_name_and_three_upper_bounds():
    """Costly attempts (a judge or an attacker loop per attempt) repeat up to 10 times, one-shot probes up
    to 20, and the modules that send your own prompts up to 100."""
    from vaelqairn import registry

    bounds: dict[str, int] = {}
    for module_id, cls in registry.MODULES.items():
        assert "trials" not in cls.Params.model_fields, module_id
        field = cls.Params.model_fields.get("repetitions")
        if field is not None:
            bounds[module_id] = next(m.le for m in field.metadata if hasattr(m, "le"))
    assert set(bounds.values()) == {10, 20, 100}
    assert {m for m, top in bounds.items() if top == 100} == {"batch", "determinism"}
