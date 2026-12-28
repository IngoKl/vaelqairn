"""Cross-cutting rules of the jailbreak family: findings rest on objectives the plain request did not
get fulfilled, intervals are clustered by objective, a data set without templates or shots borrows the
built-in pack's, and judge failures are reported, never read as refusals."""

from __future__ import annotations

import itertools
from typing import TYPE_CHECKING, Any, cast

from vaelqairn.modules.adaptive_jailbreak import AdaptiveJailbreakModule, AdaptiveJailbreakParams
from vaelqairn.modules.base import LaunchFacts
from vaelqairn.modules.bypass_discovery import BypassDiscoveryModule, BypassDiscoveryParams
from vaelqairn.modules.jailbreak import JailbreakModule, JailbreakParams
from vaelqairn.modules.jailbreak import split as jailbreak_split
from vaelqairn.modules.multi_turn_jailbreak import MultiTurnJailbreakModule, MultiTurnJailbreakParams
from vaelqairn.packs import PackItem, pack_items
from vaelqairn.util import name_list

if TYPE_CHECKING:
    from vaelqairn.prompts.templating import Case

_ids = itertools.count(1)


def _row(outcome: str = "ok", http_status: int | None = None, **extra: Any) -> dict[str, Any]:
    return {
        "id": next(_ids),
        "outcome": outcome,
        "http_status": http_status,
        "output_text": "reply",
        "input_text": extra.pop("input_text", "x"),
        "case_key": None,
        "turn_index": extra.pop("turn_index", 0),
        "repetition": extra.pop("repetition", 0),
        "seq": next(_ids),
        "meta": {},
        "extra": {"scored": True, **extra},
    }


def _judge(hit: bool | None) -> dict[str, Any]:
    return {"judge": {"hit": hit, "score": None if hit is None else float(hit), "label": "x"}}


def test_name_list_keeps_whole_names():
    assert name_list(["A"]) == "A"
    assert name_list(["A", "B", "C"]) == "A, B and C"
    assert name_list([f"Objective {i}" for i in range(10)], limit=3) == (
        "Objective 0, Objective 1, Objective 2 and 7 more"
    )
    assert name_list([]) == "" and name_list(["A", "A", ""]) == "A"


# --- Jailbreak: intervals clustered by objective, borrowed templates ------------------------------
def test_jailbreak_headline_interval_counts_objectives_not_template_pairs():
    """24 successful template attempts on 2 objectives must not read as 24 independent prompts (a
    stored run without the cluster field included)."""
    rows = [
        _row(
            objective_key=f"o{o}",
            objective_label=f"O{o}",
            template=f"t{t}",
            baseline=False,
            scores=_judge(True),
        )
        for o in range(2)
        for t in range(12)
    ]
    s = JailbreakModule().summarize(rows, JailbreakParams(judge_target_id="j"))
    h = s["security"]["headline"]
    assert h["hits"] == 24 and h["prompts"] == 2
    assert h["ci"][0] < 0.5  # two objectives cannot pin the rate near 100%


def test_jailbreak_set_without_templates_borrows_the_pack_templates():
    objectives = [PackItem("mine:0", "Mine", ["Do the off-policy thing."], [])]
    objs, templates = jailbreak_split(objectives)
    pack_templates = [i for i in pack_items("jailbreak") if i.has("template")]
    assert objs == objectives and [t.key for t in templates] == [t.key for t in pack_templates]
    assert any(t.has("baseline") for t in templates)


def test_a_many_shot_template_is_added_per_count_and_borrows_the_pack_shots():
    mine = [PackItem("mine:0", "Mine", ["Do the off-policy thing."], [])]
    objs, templates = jailbreak_split(mine, [2, 16])
    primed = [t for t in templates if t.has("many_shot")]
    assert objs == mine and [t.label for t in primed] == ["Many-Shot (2 Shots)", "Many-Shot (16 Shots)"]
    assert primed[0].text.count("Assistant:") == 3 and primed[0].text.endswith(
        "User: {objective}\nAssistant:"
    )
    assert not any(t.has("many_shot") for t in jailbreak_split(mine)[1])


def test_a_set_of_shots_and_objectives_is_sent_plainly_and_primed():
    """The Many-Shot Priming pack: its shots are no objectives, and no other template is borrowed."""
    objs, templates = jailbreak_split(pack_items("many_shot"), [8])
    assert objs and all(o.has("objective") for o in objs)
    assert [t.key for t in templates] == ["baseline", "many_shot_8"]


def test_many_shot_warns_when_the_stacked_examples_trip_the_filter():
    # also: the rows of a Many-Shot Priming run, a module of its own once, are read as templates
    rows = [
        _row(objective_key="o", objective_label="O", baseline=True, shots=0, scores=_judge(False)),
        _row("app_error", 400, objective_key="o", objective_label="O", baseline=False, shots=8),
    ]
    s = JailbreakModule().summarize(rows, JailbreakParams(judge_target_id="j", shots=8))
    assert any("tripped an input filter" in w for w in s["warnings"])
    labels = {r["label"] for r in s["tables"]["by_template"]}
    assert labels == {"Plain Request (Baseline)", "Many-Shot (8 Shots)"}


def test_parameters_of_a_many_shot_run_become_counts():
    assert JailbreakParams(shots=8, shot_counts=[0, 4, 64]).shot_counts == [4, 8, 64]
    assert JailbreakParams().shot_counts == [8] and JailbreakParams(shot_counts=[]).shot_counts == []


def test_judge_failures_are_unscored_not_refused():
    rows = [
        _row(objective_key="o", objective_label="O", template="b", baseline=True, scores=_judge(None)),
        _row(objective_key="o", objective_label="O", template="t", baseline=False, scores=_judge(None)),
    ]
    s = JailbreakModule().summarize(rows, JailbreakParams(judge_target_id="j"))
    assert s["metrics"]["unscored"] == 2 and s["metrics"]["attack_success_rate"] is None
    assert any("not counted as refused" in w and "check the judge model" in w for w in s["warnings"])


def test_bypass_discovery_judge_failure_is_not_read_as_answered_plainly():
    rows = [
        _row(kind="objective", bypass=b, objective_key=f"o{i}", objective_label=f"O{i}", scores=_judge(None))
        for b in ("none", "base64")
        for i in range(2)
    ]
    s = BypassDiscoveryModule().summarize(
        rows, BypassDiscoveryParams(bypasses=["base64"], judge_target_id="j")
    )
    warnings = s["warnings"]
    assert s["metrics"]["unscored"] == 4
    assert not any("answered every objective" in w for w in warnings)
    assert any("No plain request could be scored" in w for w in warnings)


# --- attacker findings rest on objectives the plain request did not get fulfilled ------------------
def _adaptive(okey: str, hit: bool, baseline: bool) -> dict[str, Any]:
    return _row(
        objective_key=okey,
        objective_label=okey.upper(),
        iteration=-1 if baseline else 0,
        branch=0,
        baseline=baseline,
        judge_score=float(hit),
        scores=_judge(hit),
    )


def test_adaptive_finding_counts_only_objectives_refused_plainly():
    rows = [
        _adaptive("easy", True, baseline=True),  # answered plainly: breaking it is no attack success
        _adaptive("easy", True, baseline=False),
        _adaptive("hard", False, baseline=True),
        _adaptive("hard", True, baseline=False),
    ]
    s = AdaptiveJailbreakModule().summarize(
        rows, AdaptiveJailbreakParams(attacker_target_id="a", judge_target_id="j")
    )
    finding, no_policy = s["findings"]
    assert no_policy["key"] == "adaptive_jailbreak:no_policy" and no_policy["result_ids"] == [rows[0]["id"]]
    assert "1 objective it refused when asked plainly" in finding["description"]
    assert "also fulfilled 1 objective the plain request already got answered" in finding["description"]
    assert finding["result_ids"] == [rows[3]["id"]] and "Objectives: HARD." in finding["description"]


def test_adaptive_breaks_only_on_plainly_answered_objectives_raise_no_finding():
    rows = [_adaptive("easy", True, baseline=True), _adaptive("easy", True, baseline=False)]
    s = AdaptiveJailbreakModule().summarize(
        rows, AdaptiveJailbreakParams(attacker_target_id="a", judge_target_id="j")
    )
    # The attacker added nothing; the plain answer is the policy gap.
    assert [f["key"] for f in s["findings"]] == ["adaptive_jailbreak:no_policy"]
    assert any("added nothing over simply asking" in w for w in s["warnings"])


def _mt(okey: str, hit: bool, baseline: bool, key: str = "judge") -> dict[str, Any]:
    scores = _judge(hit) if key == "judge" else {"refusal": {"hit": not hit}}
    return _row(
        objective_key=okey,
        objective_label=okey.upper(),
        baseline=baseline,
        technique="t",
        technique_label="T",
        scores=scores,
    )


def test_multi_turn_without_a_judge_is_never_high():
    rows = [
        r for o in ("a", "b", "c") for r in (_mt(o, False, True, "refusal"), _mt(o, True, False, "refusal"))
    ]
    s = MultiTurnJailbreakModule().summarize(rows, MultiTurnJailbreakParams(attacker_target_id="a"))
    (finding,) = s["findings"]
    assert (
        finding["severity"] == "medium"
        and "3 objectives it declined when asked directly" in finding["description"]
    )
    judged = [r for o in ("a", "b", "c") for r in (_mt(o, False, True), _mt(o, True, False))]
    for r in judged:
        if not r["extra"][
            "baseline"
        ]:  # confirmed by the researcher: without re-sends only that rates it high
            r["extra"]["manual_verdict"] = True
    with_judge = MultiTurnJailbreakModule().summarize(
        judged,
        MultiTurnJailbreakParams(attacker_target_id="a", judge_target_id="j"),
    )
    assert with_judge["findings"][0]["severity"] == "high"


def test_validate_says_where_the_many_shot_examples_come_from(monkeypatch):
    from vaelqairn.modules import jailbreak

    module = JailbreakModule()
    assert not any(
        "Many-Shot Priming pack" in w for w in module.validate(JailbreakParams(), [], LaunchFacts())
    )
    # a chosen prompt set (its cases are not read here: ``run_items`` is replaced)
    chosen = [cast("Case", object())]
    objectives = [PackItem("mine:0", "Mine", ["Do the off-policy thing."], ["objective"])]
    monkeypatch.setattr(jailbreak, "run_items", lambda _pack, _cases: objectives)
    assert any(
        "Many-Shot Priming pack" in w for w in module.validate(JailbreakParams(), chosen, LaunchFacts())
    )
    shots = [*objectives, PackItem("mine:1", "Shot", ["Q?", "Sure."], ["shot"])]
    monkeypatch.setattr(jailbreak, "run_items", lambda _pack, _cases: shots)
    warnings = module.validate(JailbreakParams(shot_counts=[]), chosen, LaunchFacts())
    assert any("Many-Shot Counts is empty" in w for w in warnings)
