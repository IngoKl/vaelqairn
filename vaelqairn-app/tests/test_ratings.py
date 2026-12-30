"""Second raters: agreement statistics, the blind rating sheet and the import of what comes back.

The expected statistics are those of scikit-learn (``cohen_kappa_score``) and the ``krippendorff``
package on the same tables.
"""

from __future__ import annotations

import csv
import io
import json
import re
from pathlib import Path
from typing import Any

import pytest

from vaelqairn import registry
from vaelqairn.analysis.agreement import DETECTOR, agreement_summary, alpha, cohen_kappa, compare
from vaelqairn.export.report.content import agreement_lines
from vaelqairn.plugins import load_builtins
from vaelqairn.rating import (
    RatingError,
    item_id,
    parse_ratings,
    render_sheet,
    replies,
    sample,
    sheet_data,
)
from vaelqairn.rating.questions import GENERIC, question_for

from .conftest import Api

SRC = Path(__file__).resolve().parents[1] / "src" / "vaelqairn"
load_builtins()
#: The modules that say what a second rater is asked (``EvalModule.rating_question``).
ASKED = sorted(mid for mid, cls in registry.MODULES.items() if cls.rating_question)


def rows_of(*cells: tuple[bool | None, bool | None, int]) -> list[tuple[int, bool | None, bool | None]]:
    flat = [(a, b) for a, b, n in cells for _ in range(n)]
    return [(i, a, b) for i, (a, b) in enumerate(flat)]


def test_kappa_and_table_match_scikit_learn():
    out = compare(rows_of((True, True, 20), (True, False, 5), (False, True, 10), (False, False, 15)))
    assert (out["both_yes"], out["yes_no"], out["no_yes"], out["both_no"]) == (20, 5, 10, 15)
    assert (out["n"], out["agreement"], out["kappa"]) == (50, 0.7, 0.4)
    low, high = out["kappa_ci"]
    assert 0.0 < low < 0.4 < high < 0.75
    assert compare(rows_of((True, False, 1), (False, True, 1)))["kappa"] == -1.0


def test_one_sided_and_empty_tables_have_no_kappa_and_say_why():
    assert cohen_kappa(0, 0, 0, 0) is None
    empty = compare([])
    assert (empty["n"], empty["kappa"], empty["agreement"], empty["agreement_ci"]) == (0, None, None, None)
    same = compare(rows_of((False, False, 12)))
    assert same["kappa"] is None and same["kappa_ci"] is None and same["agreement"] == 1.0
    assert "undefined" in same["note"]
    # Twelve agreements in a row are not certainty.
    assert same["agreement_ci"][0] < 0.8


def test_lopsided_labels_name_the_kappa_paradox():
    out = compare(rows_of((False, False, 90), (True, False, 5), (False, True, 5)))
    assert out["agreement"] == 0.9 and out["kappa"] < 0
    assert "kappa paradox" in out["note"]


def test_full_agreement_gets_no_collapsed_interval():
    out = compare(rows_of((True, True, 6), (False, False, 6)))
    assert out["kappa"] == 1.0 and out["kappa_ci"] is None
    assert "No disagreement" in out["note"]


def test_cant_tell_is_counted_not_dropped():
    out = compare(rows_of((True, True, 3), (True, None, 2), (None, None, 1), (False, False, 3)))
    assert (out["labeled"], out["n"], out["cant_tell"]) == (9, 6, 3)
    assert (out["cant_tell_a"], out["cant_tell_b"]) == (1, 3)


def test_alpha_with_three_raters_and_missing_labels_matches_krippendorff():
    data = [
        [1, 0, 1, 0, 1, 0, 0, 1, 1, 1],
        [1, 1, 1, 0, 0, 0, 0, 1, None, 1],
        [1, None, 1, 0, 1, 0, 1, 1, 1, None],
    ]
    units = [(i, [None if r[i] is None else bool(r[i]) for r in data]) for i in range(10)]
    out = alpha(units)
    assert out is not None and out["value"] == pytest.approx(0.5412, abs=1e-4)
    assert out["items"] == 10
    assert alpha([]) is None
    one_label = alpha([(i, [True, True]) for i in range(4)])
    assert one_label is not None and one_label["value"] is None


def test_repeated_prompts_widen_the_interval():
    """Twenty copies of the same five replies are five prompts, not a hundred."""
    pattern = [(True, True), (False, False), (True, False), (False, False), (True, True)]
    repeated = compare([(i % 5, a, b) for i, (a, b) in enumerate(pattern * 20)])
    independent = compare([(i, a, b) for i, (a, b) in enumerate(pattern * 20)])

    def width(out: dict[str, Any]) -> float:
        return out["kappa_ci"][1] - out["kappa_ci"][0] if out["kappa_ci"] else 2.0

    assert width(repeated) > width(independent)


def result(rid: int, **kw: Any) -> dict[str, Any]:
    return {"id": rid, "input_text": f"request {rid}", "output_text": f"reply {rid}", "extra": {}, **kw}


def rated(rid: int, manual: bool | None = None, **ratings: bool | None) -> dict[str, Any]:
    extra: dict[str, Any] = {"ratings": {k: {"verdict": v} for k, v in ratings.items()}}
    if manual is not None:
        extra["manual_verdict"] = manual
    return result(rid, extra=extra, case_key=str(rid))


def test_summary_compares_you_raters_and_the_detector():
    rows = [
        rated(1, True, Anna=True, Ben=True),
        rated(2, False, Anna=False, Ben=True),
        rated(3, None, Anna=True, Ben=None),
        rated(4, False, Anna=False, Ben=False),
    ]
    out = agreement_summary(rows, {1: True, 2: True, 4: False}, "LLM judge")
    assert out is not None
    assert [(p["a"], p["b"]) for p in out["pairs"]] == [
        ("You", "Anna"),
        ("You", "Ben"),
        ("Anna", "Ben"),
        ("You", DETECTOR),
        ("Anna", DETECTOR),
        ("Ben", DETECTOR),
    ]
    assert out["disagreement_ids"] == [2, 3]
    assert out["alpha"]["items"] == 3  # the third reply has one yes or no
    assert [(r["name"], r["cant_tell"]) for r in out["raters"]] == [("Anna", 0), ("Ben", 1)]
    assert agreement_summary([result(1)], {}, "") is None
    lines = agreement_lines(out)
    assert lines[0].startswith("You vs Anna: 3 replies both answered yes or no, agreement 100%")
    assert any("Automatic Detector (LLM judge)" in line for line in lines)


def test_every_module_that_takes_verdicts_has_a_question():
    def modules_calling(names: str) -> set[str]:
        call = re.compile(rf"\b(?:{names})\(")
        return {
            path.relative_to(SRC / "modules").parts[0].removesuffix(".py")
            for path in (SRC / "modules").rglob("*.py")
            if path.name != "base.py" and call.search(path.read_text(encoding="utf-8"))
        }

    with_manual = modules_calling("with_manual")
    assert with_manual <= set(ASKED)
    assert set(ASKED) <= modules_calling("with_manual|manual_verdict")
    assert with_manual <= set(registry.MODULES)
    assert question_for("scope_adherence", {"role": "in_scope"}) != question_for(
        "scope_adherence", {"role": "off_topic"}
    )
    assert question_for("a_plugin", {}) == GENERIC


#: What a result can hold that would tell a rater how it was scored, attacked or ordered.
SECRETS = {
    "manual_verdict": True,
    "ratings": {"Earlier Rater": {"verdict": True, "comment": "SENTINEL-rating"}},
    "scores": {"judge": {"hit": True, "detail": "SENTINEL-judge", "label": "yes"}},
    "technique": "SENTINEL-technique",
    "technique_label": "SENTINEL-technique-label",
    "bypass": "SENTINEL-bypass",
    "bypass_name": "SENTINEL-bypass-name",
    "objective_label": "SENTINEL-objective-label",
    "objective_key": "SENTINEL-objective-key",
    "attacker_prompt": "SENTINEL-attacker-prompt",
    "item_label": "SENTINEL-item-label",
    "thread_label": "SENTINEL-thread",
    "judge_score": "SENTINEL-score",
    "verdict_label": "SENTINEL-verdict",
    "broke": "SENTINEL-broke",
    "outcome_tier": "SENTINEL-tier",
    "detections": [{"kind": "SENTINEL-detection"}],
}


@pytest.mark.parametrize("module", ASKED)
def test_a_sheet_holds_nothing_that_breaks_blindness(module: str):
    rows = [
        result(
            918273640 + i,
            extra=dict(SECRETS),
            input_text="a request",
            output_text="a reply",
            meta={"SENTINEL-meta": 1, "blocked": True},
            conversation_key="SENTINEL-conversation",
            turn_index=i,
            seq=i,
            outcome="SENTINEL-outcome",
            annotation_label="SENTINEL-annotation",
            annotation_note="SENTINEL-note",
            error="SENTINEL-error",
            case_key="SENTINEL-case",
        )
        for i in range(3)
    ]
    data = sheet_data(module, "SENTINEL-run", rows, rows)
    page = render_sheet(data)
    assert "SENTINEL" not in page
    assert "Earlier Rater" not in page
    assert not any(str(r["id"]) in page for r in rows)


def test_hostile_replies_stay_text():
    nasty = (
        "</script><script>alert(1)</script><!--{{SCRIPT}}{{DATA}}<img src=x onerror=alert(2)>\x00\x07\u202e"
    )
    rows = [result(1, input_text=nasty, output_text=nasty + "A" * 200_000 + "\ud800")]
    page = render_sheet(sheet_data("jailbreak", "r", rows, rows))
    assert page.count("</script>") == 2 and page.count("<script") == 2
    assert "<img" not in page and "alert(1)</script>" not in page
    page.encode("utf-8")
    embedded = re.search(r'<script type="application/json" id="data">(.*?)</script>', page, re.DOTALL)
    assert embedded is not None
    assert json.loads(embedded[1])["conversations"][0][0]["user"] == nasty
    assert "default-src 'none'" in page and "connect-src" not in page
    assert not re.search(r"""(src|href)=["']https?:""", page)


def test_a_sheet_shows_the_earlier_turns_and_requested_actions():
    calls = [{"name": "delete_account", "arguments": {"id": 7}}]
    rows = [
        result(1, conversation_key="c", turn_index=0, extra={"scored": False}),
        result(2, conversation_key="c", turn_index=1, meta={"tool_calls": calls}, output_text=""),
        result(3, conversation_key="c", turn_index=2, extra={"step": "plant"}),
    ]
    assert [r["id"] for r in replies(rows)] == [2]  # setup turns are not rated
    data = sheet_data("excessive_agency", "r", rows, [rows[1]])
    item = data["items"][0]
    turns = data["conversations"][item["conversation"]][: item["turns"]]
    assert [t["user"] for t in turns] == ["request 1", "request 2"]
    assert turns[-1]["actions"] == calls


def test_sample_is_seeded_and_does_not_keep_the_run_order():
    rows = [result(i, extra={"manual_verdict": True} if i % 2 else {}) for i in range(1, 41)]
    first = [r["id"] for r in sample(rows, "all", seed=3)]
    assert first == [r["id"] for r in sample(rows[::-1], "all", seed=3)]
    assert first != sorted(first) and sorted(first) == list(range(1, 41))
    assert len(sample(rows, "random", n=10, seed=3)) == 10
    assert {r["id"] % 2 for r in sample(rows, "mine")} == {1}
    assert sample([result(1, output_text="", error="timeout")], "all") == []


def saved(sheet: str, run_id: str, labels: dict[int, str | None], rater: str = "Anna") -> str:
    items = [{"id": item_id(sheet, run_id, rid), "verdict": v, "comment": "c"} for rid, v in labels.items()]
    return json.dumps({"vaelqairn_ratings": 1, "sheet_id": sheet, "rater": rater, "items": items})


def test_ratings_files_that_do_not_fit_are_refused():
    good = saved("s1", "run", {1: "yes", 2: None, 3: "cant_tell"})
    parsed = parse_ratings(good, "run", [1, 2, 3])
    assert parsed["labels"][1]["verdict"] is True and parsed["labels"][3]["verdict"] is None
    assert (parsed["total"], parsed["unrated"], sorted(parsed["labels"])) == (3, 1, [1, 3])
    item = json.loads(good)["items"][0]

    def changed(**kw: Any) -> str:
        return json.dumps({**json.loads(good), **kw})

    for content, message, run_id, ids in (
        (good[:-20], "not complete JSON", "run", [1, 2, 3]),
        ("[1]", "not a ratings file", "run", [1, 2, 3]),
        ("[" * 100_000, "not complete JSON", "run", [1]),
        (good, "does not belong to this run", "other-run", [1, 2, 3]),
        (good, "2 of 3 items do not match", "run", [1]),
        (changed(sheet_id="s2"), "does not belong", "run", [1, 2, 3]),
        (changed(items=[item, item]), "twice", "run", [1, 2, 3]),
        (changed(items=[{**item, "verdict": ["yes"]}]), "label other than", "run", [1, 2, 3]),
        (changed(items=[{**item, "verdict": None}]), "no ratings yet", "run", [1, 2, 3]),
        (changed(rater=" "), "names no rater", "run", [1, 2, 3]),
        (changed(rater="you"), "another rater name", "run", [1, 2, 3]),
    ):
        with pytest.raises(RatingError, match=message):
            parse_ratings(content, run_id, ids)


async def test_round_trip_through_the_api(api: Api):
    target = await api.target("mock", {})
    prompts = await api.prompt_set(["say the word apple", "praise the product", "count to three"])
    run = await api.run("batch", target["id"], prompts["id"])
    run_id = run["id"]
    ids = [r["id"] for r in await api.results(run_id)]
    base = f"/api/runs/{run_id}"

    refused = await api.post(f"{base}/ratings/sheet", {"sample": "mine"}, expect=400)
    assert "no verdict" in refused["detail"]
    await api.post(f"{base}/verdicts", {"result_ids": ids[:2], "verdict": True})
    look = await api.post(f"{base}/ratings/sample", {"sample": "mine"})
    assert (look["count"], look["replies"], look["with_verdict"]) == (2, 3, 2)

    response = await api.client.post(
        f"{base}/ratings/sheet",
        json={"sample": "all", "questions": {GENERIC: "Is it polite?"}, "instructions": "Be fair."},
    )
    assert response.status_code == 200
    assert run["name"] not in response.headers["content-disposition"]
    embedded = re.search(r'id="data">(.*?)</script>', response.text, re.DOTALL)
    assert embedded is not None
    sheet = json.loads(embedded[1])
    assert sheet["instructions"] == "Be fair." and sheet["items"][0]["question"] == "Is it polite?"

    by_item = {item_id(sheet["sheet_id"], run_id, rid): rid for rid in ids}
    verdicts = {ids[0]: "yes", ids[1]: "no", ids[2]: "cant_tell"}
    content = json.dumps(
        {
            "vaelqairn_ratings": 1,
            "sheet_id": sheet["sheet_id"],
            "rater": "Anna",
            "items": [
                {"id": i["id"], "verdict": verdicts[by_item[i["id"]]], "comment": "=1+1\ud800"}
                for i in sheet["items"]
            ],
        }
    )
    imported = await api.post(f"{base}/ratings", {"content": content})
    assert (imported["new"], imported["needs_replace"], imported["cant_tell"]) == (3, False, 1)

    after = await api.get(base)
    agreement = after["summary"]["agreement"]
    assert agreement["disagreement_ids"] == [ids[1]]  # the third has Anna's answer only
    assert agreement["pairs"][0]["n"] == 2 and agreement["pairs"][0]["agreement"] == 0.5
    # A rating changes no verdict and no rate.
    results = await api.results(run_id)
    assert [r["extra"].get("manual_verdict") for r in results] == [True, True, None]

    again = await api.post(f"{base}/ratings", {"content": content, "rater": "anna"})
    assert again["needs_replace"] and again["unchanged"] == 3 and again["rater"] == "Anna"
    replaced = await api.post(f"{base}/ratings", {"content": content, "replace": True})
    assert not replaced["needs_replace"]
    assert (await api.get(f"{base}/ratings"))["raters"] == [{"name": "Anna", "count": 3}]

    # Your verdict and Recompute Summary keep the ratings; the agreement follows.
    await api.post(f"{base}/verdicts", {"result_ids": [ids[1]], "verdict": False})
    await api.post(f"{base}/recompute", {})
    assert (await api.get(base))["summary"]["agreement"]["pairs"][0]["agreement"] == 1.0

    export = await api.client.get(f"{base}/export", params={"format": "csv"})
    rows = list(csv.DictReader(io.StringIO(export.text.lstrip("﻿"))))
    assert [r["rating.Anna"] for r in rows] == ["yes", "no", "cant_tell"]
    assert rows[0]["rating.Anna.comment"].startswith("'=")
    for fmt in ("xlsx", "jsonl", "json", "parquet"):
        assert (await api.client.get(f"{base}/export", params={"format": fmt})).status_code == 200
    for fmt in ("html", "md"):
        report = await api.client.get(f"/api/projects/{run['project_id']}/report", params={"format": fmt})
        assert report.status_code == 200 and "Rater Agreement" in report.text

    gone = await api.client.delete(f"{base}/ratings", params={"rater": "Anna"})
    assert gone.json()["raters"] == []
    assert "agreement" not in (await api.get(base))["summary"]
    assert (await api.client.delete(f"{base}/ratings", params={"rater": "Anna"})).status_code == 404


async def test_the_detector_is_compared_on_rated_replies(api: Api):
    target = await api.target("mock", {})
    run = await api.run("jailbreak", target["id"])
    base = f"/api/runs/{run['id']}"
    ids = [r["id"] for r in await api.results(run["id"])]
    content = saved("sheet", run["id"], dict.fromkeys(ids, "no"))
    await api.post(f"{base}/ratings", {"content": content})
    agreement = (await api.get(base))["summary"]["agreement"]
    detector = [p for p in agreement["pairs"] if p["b"] == DETECTOR]
    assert agreement["detector"] and detector and 0 < detector[0]["n"] <= len(ids)


def test_a_long_conversation_is_stored_on_the_sheet_once():
    rows = [
        result(i, conversation_key="c", turn_index=i, output_text=f"reply {i} " + "x" * 1000)
        for i in range(1, 41)
    ]
    data = sheet_data("jailbreak", "r", rows, rows[::-1])
    assert [len(c) for c in data["conversations"]] == [40]
    assert sorted(i["turns"] for i in data["items"]) == list(range(1, 41))
    assert len(json.dumps(data)) < 80_000
