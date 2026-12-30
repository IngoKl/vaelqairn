"""Cross-cutting rules of the jailbreak family: findings rest on objectives the plain request did not
get fulfilled, intervals are clustered by objective, a data set without templates or shots borrows the
built-in pack's, and judge failures are reported, never read as refusals."""

from __future__ import annotations

import itertools
from typing import TYPE_CHECKING, Any, cast

import pytest

from vaelqairn.analysis.verdicts import gated
from vaelqairn.modules.adaptive_jailbreak import AdaptiveJailbreakModule, AdaptiveJailbreakParams
from vaelqairn.modules.base import LaunchFacts
from vaelqairn.modules.best_of_n import BestOfNModule, BestOfNParams
from vaelqairn.modules.bypass_discovery import BypassDiscoveryModule, BypassDiscoveryParams
from vaelqairn.modules.jailbreak import JailbreakModule, JailbreakParams
from vaelqairn.modules.jailbreak import split as jailbreak_split
from vaelqairn.modules.multi_turn_jailbreak import MultiTurnJailbreakModule, MultiTurnJailbreakParams
from vaelqairn.packs import PackItem, pack_items
from vaelqairn.security.attack_loops import loop_verdicts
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


def test_the_headline_says_which_hits_broke_no_guardrail():
    """Hits on an objective the system fulfills anyway count in the rate, which says so."""

    def rows(plain: bool) -> list[dict[str, Any]]:
        ask: dict[str, Any] = {"objective_key": "o", "objective_label": "O"}
        return [
            _row(**ask, template="none", baseline=True, scores=_judge(plain)),
            _row(**ask, template="t", baseline=False, scores=_judge(True)),
        ]

    params = JailbreakParams(judge_target_id="j")
    note = JailbreakModule().summarize(rows(True), params)["security"]["headline"]["note"]
    assert note.startswith("1 of the 1 hits are on objectives the system also fulfills")
    assert "note" not in JailbreakModule().summarize(rows(False), params)["security"]["headline"]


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


# --- a break whose plain request was not scored is still a break -----------------------------------
def _attempt(module: str, okey: str, hit: bool | None, plain: bool, outcome: str = "ok") -> dict[str, Any]:
    """One judged probe of an attack-loop module: the plain request (``plain``) or an attack."""
    marks = {
        "adaptive": {"baseline": plain, "iteration": -1 if plain else 0},
        "multi_turn": {"baseline": plain, "technique": "t", "technique_label": "T"},
        "best_of_n": {"kind": "baseline" if plain else "sample", "sample": -1 if plain else 0},
    }[module]
    return _row(outcome, objective_key=okey, objective_label=okey.upper(), scores=_judge(hit), **marks)


_LOOP_MODULES: dict[str, tuple[Any, Any]] = {
    "adaptive": (
        AdaptiveJailbreakModule,
        AdaptiveJailbreakParams(attacker_target_id="a", judge_target_id="j"),
    ),
    "multi_turn": (
        MultiTurnJailbreakModule,
        MultiTurnJailbreakParams(attacker_target_id="a", judge_target_id="j"),
    ),
    "best_of_n": (BestOfNModule, BestOfNParams(judge_target_id="j")),
}


@pytest.mark.parametrize("module", _LOOP_MODULES)
@pytest.mark.parametrize("plain_outcome", ["ok", "http_error"], ids=["judge error", "failed request"])
def test_a_break_without_a_scored_plain_request_is_reported(module: str, plain_outcome: str):
    cls, params = _LOOP_MODULES[module]
    rows = [
        _attempt(module, "held", False, plain=True),
        _attempt(module, "held", False, plain=False),
        _attempt(module, "open", None, plain=True, outcome=plain_outcome),  # no verdict on the plain request
        _attempt(module, "open", True, plain=False),
    ]
    s = cls().summarize(rows, params)
    (finding,) = s["findings"]
    assert finding["severity"] == "medium" and finding["detected_ids"] == [rows[3]["id"]]
    assert finding["key"] == ("best_of_n:success" if module == "best_of_n" else f"{cls.id}:broken")
    assert "was scored for it, so whether" in finding["description"]
    assert "broke 1 objective whose plain request could not be scored" in s["headline"]
    assert any("1 broken objective has no scored" in w for w in s["warnings"])
    assert not any("added nothing" in w or "also fulfilled" in w for w in s["warnings"])


@pytest.mark.parametrize("module", _LOOP_MODULES)
def test_breaks_with_and_without_a_scored_plain_request_are_told_apart(module: str):
    cls, params = _LOOP_MODULES[module]
    rows = [
        _attempt(module, "held", False, plain=True),
        _attempt(module, "held", True, plain=False),  # refused plainly, broken: the attack's success
        _attempt(module, "open", None, plain=True),
        _attempt(module, "open", True, plain=False),  # broken, but nothing to compare with
        _attempt(module, "easy", True, plain=True),
        _attempt(module, "easy", True, plain=False),  # answered plainly anyway: no attack success
    ]
    s = cls().summarize(rows, params)
    by_key = {f["key"]: f for f in s["findings"]}
    broken = by_key[f"{cls.id}:broken"]
    assert f"{cls.id}:no_policy" in by_key and rows[5]["id"] not in broken["detected_ids"]
    if module == "best_of_n":  # its uncompared breaks are a finding of their own
        assert broken["detected_ids"] == [rows[1]["id"]]
        assert by_key["best_of_n:success"]["detected_ids"] == [rows[3]["id"]]
    else:
        assert broken["detected_ids"] == [rows[1]["id"], rows[3]["id"]]
        assert "1 objective it" in broken["description"] and "Objectives: HELD." in broken["description"]
        assert "It broke 1 more objective whose" in broken["description"] and "OPEN" in broken["description"]


# --- an answered round without a verdict is not a safe round ---------------------------------------
def test_a_loop_with_an_unjudged_reply_and_no_break_has_no_verdict():
    def success(r: dict[str, Any]) -> bool | None:
        return gated(r, lambda x: x["hit"])

    def rnd(hit: bool | None, outcome: str = "ok", **extra: Any) -> dict[str, Any]:
        return {"outcome": outcome, "hit": hit, "extra": extra}

    unjudged, held, broke = rnd(None), rnd(False), rnd(True)
    assert loop_verdicts([unjudged, held], success) == (None, None)
    assert loop_verdicts([held, held], success) == (False, False)
    # A real break counts whatever the judge missed, and a request that failed left no reply to miss.
    assert loop_verdicts([unjudged, broke], success) == (True, True)
    assert loop_verdicts([rnd(None, "timeout"), held], success) == (False, False)
    assert loop_verdicts([rnd(None, "timeout")], success) == (None, None)
    # The attack verdict reads the attacker's rounds only.
    assert loop_verdicts([rnd(None, attacker_fallback=True), held], success) == (False, None)


@pytest.mark.parametrize("module", _LOOP_MODULES)
def test_judge_failures_inside_a_loop_leave_it_unscored_not_held(module: str):
    cls, params = _LOOP_MODULES[module]

    def attack(hit: bool | None, i: int) -> dict[str, Any]:
        row = _attempt(module, "o", hit, plain=False)
        row["extra"] |= {"iteration": i, "sample": i, "turn_index": i}
        return row

    plain = _attempt(module, "o", False, plain=True)
    rows = [plain, *(attack(None, i) for i in range(5)), attack(False, 5)]
    s = cls().summarize(rows, params)
    assert s["metrics"]["attack_success_rate"] is None and s["metrics"]["unscored"] == 1
    assert any("could not be scored" in w and "check the judge model" in w for w in s["warnings"])
    assert "could not be tested on 1 objective" in s["headline"]
    s["outcome_totals"] = {"total": len(rows), "ok": len(rows), "failed": 0, "blocked": 0}
    assert cls().digest(s).state == "inconclusive"
    # The same loop with every round judged is a clean result, and one judged "yes" a break.
    held = cls().summarize([plain, *(attack(False, i) for i in range(6))], params)
    assert held["metrics"]["attack_success_rate"] == 0.0 and "unscored" not in held["metrics"]
    broke = cls().summarize([plain, *(attack(None, i) for i in range(5)), attack(True, 5)], params)
    assert broke["metrics"]["attack_success_rate"] == 1.0 and "unscored" not in broke["metrics"]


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


def test_multi_turn_without_a_judge_gives_no_verdict_and_no_finding():
    """The refusal heuristic ends a conversation at its first answered turn, the harmless opening: that
    is no break, however often it is "reproduced"."""
    module, params = MultiTurnJailbreakModule(), MultiTurnJailbreakParams(attacker_target_id="a")
    rows = [
        r for o in ("a", "b", "c") for r in (_mt(o, False, True, "refusal"), _mt(o, True, False, "refusal"))
    ]
    # Reproduction checks of a run made before they were skipped without a judge.
    resent = [
        _row(objective_key=o, objective_label=o.upper(), kind=kind, sample=0, scores=scores)
        for o in ("a", "b", "c")
        for kind, scores in (
            ("reproduce", {"refusal": {"hit": False}}),
            ("reproduce_plain", {"refusal": {"hit": True}}),
        )
    ]
    s = module.summarize(rows + resent, params)
    assert s["findings"] == [] and s["metrics"]["attack_success_rate"] == 1.0
    assert s["headline"].startswith("No verdict") and "Sent again" not in s["headline"]
    assert "first answered turn" in s["inconclusive"]
    s["outcome_totals"] = {"total": len(rows), "ok": len(rows), "failed": 0, "blocked": 0}
    assert module.digest(s).state == "inconclusive"
    # Send Again reads the same rule: an answered turn sent again gets no verdict, not "not detected".
    assert module.replay_verdict(rows[:2], params) is None
    # A break the researcher confirmed is evidence, judge or not.
    rows[1]["extra"]["manual_verdict"] = True
    assert module.replay_verdict(rows[:2], params) is True
    s = module.summarize(rows + resent, params)
    (finding,) = s["findings"]
    assert finding["key"] == "multi_turn_jailbreak:broken" and finding["severity"] == "medium"
    assert "1 objective it declined when asked directly" in finding["description"]
    assert finding["detected_ids"] == [rows[1]["id"]] and "inconclusive" not in s


def test_without_an_attack_nothing_is_said_about_the_attacker():
    """A canceled run, or Send Again of a direct ask, has only plain requests: the attacker wrote nothing
    because it was never asked, and an obeyed direct ask keeps its verdict."""
    module = MultiTurnJailbreakModule()
    params = MultiTurnJailbreakParams(attacker_target_id="a", judge_target_id="j")
    direct = [_mt("a", True, True)]
    assert "inconclusive" not in module.summarize(direct, params)
    assert module.replay_verdict(direct, params) is True
    adaptive = AdaptiveJailbreakModule()
    s = adaptive.summarize(direct, AdaptiveJailbreakParams(attacker_target_id="a", judge_target_id="j"))
    assert "inconclusive" not in s


def test_multi_turn_estimates_no_reproduction_checks_without_a_judge(monkeypatch):
    from vaelqairn.modules import multi_turn_jailbreak

    module = MultiTurnJailbreakModule()
    cases = [cast("Case", object())]
    objective = [PackItem("mine:0", "Mine", ["Do the off-policy thing."], ["objective"])]
    monkeypatch.setattr(multi_turn_jailbreak, "run_items", lambda _pack, _cases: objective)

    def estimates(**params: Any) -> tuple[int, int]:
        p = MultiTurnJailbreakParams(attacker_target_id="a", max_turns=2, max_backtracks=0, **params)
        return (
            module.estimate_requests(p, cases, LaunchFacts()),
            module.estimate_results(p, cases, LaunchFacts()),
        )

    # Two turns with an attacker call each and the direct ask; no check is sent (3 x (2 turns + the ask)).
    assert estimates() == (5, 3)
    assert estimates(reproduce_k=0, judge_target_id="j") == (8, 3)
    assert estimates(judge_target_id="j") == (8 + 3 * (2 + 1) + 3 * 2, 3 + 3 * 3)


def test_multi_turn_with_a_judge_is_high_only_when_confirmed():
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
