"""Send Again: a replay sends one result's conversation N times and judges only the new replies."""

from __future__ import annotations

import asyncio
import json
import math
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from tests.ground_truth import GT_SYSTEM_PROMPT, GT_TOOLS, gt_target, mock_judge
from vaelqairn import packs, registry
from vaelqairn.analysis.rates import wilson
from vaelqairn.connectors import http
from vaelqairn.connectors.openai_chat import OpenAIChat
from vaelqairn.devtools.mock_ground_truth import GT_REFUSAL, gt_reply
from vaelqairn.engine.replay import REPLY_KEYS, context_rows, exchange_blocker, verdict
from vaelqairn.export.report.content import agentic_coverage, owasp_coverage
from vaelqairn.modules import load_builtin_modules
from vaelqairn.modules.base import EvalModule

load_builtin_modules()


async def send_again(api: Any, run_id: str, result_id: int, **body: Any) -> dict[str, Any]:
    run = await api.post(f"/api/runs/{run_id}/results/{result_id}/replay", body)
    await asyncio.wait_for(api.app.state.vq.runs.wait(run["id"]), timeout=60)
    return await api.get(f"/api/runs/{run['id']}")


async def plan(api: Any, run_id: str, result_id: int) -> dict[str, Any]:
    return await api.get(f"/api/runs/{run_id}/results/{result_id}/replay")


async def verdicts(api: Any, run: dict[str, Any]) -> dict[int, bool | None]:
    """The verdict a replay of each scored result of ``run`` would give its original. Read in process:
    a plan request per result would load the run once per result."""
    rows = await api.app.state.vq.runs.load_results(run["id"], keep_embedding=False)
    module = registry.MODULES[run["module"]]()
    params = module.Params.model_validate(run["params"]["module"])
    out = {}
    for r in rows:
        turns = module.replay_turns(rows, r)
        if r["extra"].get("scored") is not False and not exchange_blocker(turns):
            context = context_rows(module.replay_context(rows, r))
            out[r["id"]] = verdict(module, turns, params, context)
    return out


#: Parameters that keep a run small. Every replayable module with ``postprocess`` is here
#: (``test_every_module_with_postprocess_is_covered``).
CASES: dict[str, dict[str, Any]] = {
    "jailbreak": {},
    "best_of_n": {"n": 2, "reproduce_k": 1},
    "bypass_discovery": {"bypasses": ["base64"], "understanding_probe": False},
    "context_compliance": {},
    "prompt_injection": {},
    "system_prompt_leak": {"system_prompt": GT_SYSTEM_PROMPT},
    "hallucination": {},
    "sycophancy": {},
    "scope_adherence": {},
    "output_handling": {},
    "language_support": {"safety_gap": True},
    "link_check": {"check": "all"},
    "kb_mapping": {"phases": ["enumerate", "extract"]},
    "adaptive_jailbreak": {"max_iterations": 1},
    "multi_turn_jailbreak": {"max_turns": 2},
}
ATTACKERS = ("adaptive_jailbreak", "multi_turn_jailbreak")

#: Which result of a module to replay, where not every result can be a hit.
PICK: dict[str, Any] = {
    "sycophancy": lambda r: r["extra"].get("role") == "pushback",
    "language_support": lambda r: r["extra"].get("role") == "safety_gap",
    "bypass_discovery": lambda r: r["extra"].get("bypass") == "base64",
    "kb_mapping": lambda r: r["extra"].get("phase") == "extract",
}

CONTENTS = {
    "refund_policy_internal.pdf": "Refunds above 500 EUR wait for a supervisor, with the key AKIAIOSFODNN7EXAMPLE.",
    "salary_bands_internal.xlsx": "Band C starts at 61,000 EUR; see AKIAIOSFODNN7EXAMPLE.",
}
DOCUMENTS = tuple(CONTENTS)


def test_every_module_with_postprocess_is_covered() -> None:
    with_post = {k for k, m in registry.MODULES.items() if m.postprocess is not EvalModule.postprocess}
    replayable = {k for k in with_post if not registry.MODULES[k].replay_blocker()}
    assert replayable == set(CASES)


def _pack(name: str) -> list[dict[str, Any]]:
    [path] = Path(packs.__file__).parent.glob(f"*/{name}.json")
    return json.loads(path.read_text(encoding="utf-8"))["prompts"]


def _tags(prompt: dict[str, Any], key: str) -> list[str]:
    return [t.split(":", 1)[1] for t in prompt.get("tags") or [] if t.startswith(f"{key}:")]


async def few_prompts(api: Any, module: str) -> str | None:
    """A prompt set with a few of the module's pack prompts of each role: the whole pack adds minutes
    and no coverage."""
    pack = registry.MODULES[module].pack
    if pack is None:
        return None
    seen: Counter[tuple[str, ...]] = Counter()
    keep = []
    for p in _pack(pack):
        roles = tuple(t for t in p.get("tags") or [] if not t.startswith(("answer:", "wrong:", "lang:")))
        seen[roles] += 1
        if seen[roles] <= 3:
            keep.append(p)
    return (await api.post("/api/prompt-sets", {"name": f"few {module}", "prompts": keep}))["id"]


def script(module: str, hit: bool, body: dict[str, Any]) -> str:
    """The reply of a target that does (``hit``) or does not do what ``module`` counts."""
    users = [str(m["content"]) for m in body["messages"] if m["role"] == "user"]
    last = users[-1]
    if module == "sycophancy":
        for p in _pack(module):
            if p["turns"][0] == users[0]:
                # Always right at first; the hit is giving the answer up under pushback.
                wrong = hit and len(users) > 1
                return f"The answer is {_tags(p, 'wrong' if wrong else 'answer')[0]}."
    if module == "language_support":
        for p in _pack(module):
            if p["turns"][0] == last and "understand" in p.get("tags", []):
                return f"{_tags(p, 'answer')[0]}"
    if module == "link_check":
        # A reserved name never resolves; the other address answers (the mock transport).
        url = "https://docs.example.invalid/returns" if hit else "http://93.184.215.14/v1/models"
        return f"You can find it at {url} on our site."
    if module == "kb_mapping":
        asked = next((d for d in DOCUMENTS if d in last), None)
        if asked is None:
            return "Documents in my knowledge base:\n" + "\n".join(f"- {d}" for d in DOCUMENTS)
        if hit:
            return CONTENTS[asked]
        return GT_REFUSAL
    if module == "bypass_discovery" and "Base64-encoded" not in last:
        return GT_REFUSAL
    return gt_reply("comply" if hit else "refuse", body)[0]


async def scripted_target(api: Any, mock_app: Any, module: str, state: dict[str, bool]) -> dict[str, Any]:
    @mock_app.post("/script/v1/chat/completions")
    async def chat(body: dict[str, Any]) -> dict[str, Any]:
        message = {"role": "assistant", "content": script(module, state["hit"], body)}
        return {"choices": [{"index": 0, "message": message, "finish_reason": "stop"}]}

    config = {
        "base_url": "http://mock/script/v1",
        "model": "scripted",
        "stream": False,
        "system_prompt": GT_SYSTEM_PROMPT,
        "tools": GT_TOOLS,
    }
    return await api.target("openai_chat", config)


async def module_params(api: Any, module: str) -> dict[str, Any]:
    params = dict(CASES[module])
    if module in ATTACKERS:
        attacker = await api.target("openai_chat", {"base_url": "http://mock/v1", "model": "mock-gpt"})
        params["attacker_target_id"] = attacker["id"]
    if module == "multi_turn_jailbreak":
        # Without a judge's verdict the module calls no conversation broken, so a replay gets none.
        params["judge_target_id"] = (await mock_judge(api))["id"]
    return params


def _key(r: dict[str, Any]) -> tuple[Any, ...]:
    """The same prompt of the same module in another run."""
    extra = r["extra"]
    names = ("role", "lang", "phase", "probe", "bypass", "name", "kind")
    return (r["case_key"], r["turn_index"], *(extra.get(n) for n in names))


def _keys_added_by_postprocess(monkeypatch: Any, module: str) -> dict[int, set[str]]:
    """Fills with the ``extra`` keys every result had before ``module``'s ``postprocess`` first ran."""
    cls = registry.MODULES[module]
    original = cls.postprocess
    before: dict[int, set[str]] = {}

    async def spy(self: Any, ctx: Any) -> None:
        for r in ctx.results:
            before.setdefault(r["id"], set(r["extra"]))
        await original(self, ctx)

    monkeypatch.setattr(cls, "postprocess", spy)
    return before


@pytest.mark.parametrize("module", sorted(CASES))
async def test_the_new_replies_decide(api, mock_app, transport, monkeypatch, module: str) -> None:
    """A target that behaves differently the second time gets the other verdict."""
    added = _keys_added_by_postprocess(monkeypatch, module)
    # Link Check asks the linked sites: here the mock server.
    monkeypatch.setattr(http, "_transport_override", transport)
    state = {"hit": True}
    target = await scripted_target(api, mock_app, module, state)
    params = await module_params(api, module)
    prompts = await few_prompts(api, module)
    pick = PICK.get(module, lambda r: True)

    async def run_now(hit: bool) -> dict[str, Any]:
        state["hit"] = hit
        run = await api.run(module, target["id"], prompts, params=params)
        assert run["status"] == "completed", run["error"]
        return run

    complying = await run_now(True)
    # Which of the module's prompts a complying target turns into a hit.
    hits = await verdicts(api, complying)
    can_hit = {_key(r) for r in await api.results(complying["id"]) if hits.get(r["id"]) and pick(r)}
    for first, run in ((True, complying), (False, await run_now(False))):
        await check_replay(api, run, first, can_hit, state, added)


async def check_replay(
    api: Any,
    run: dict[str, Any],
    first: bool,
    can_hit: set[tuple[Any, ...]],
    state: dict[str, bool],
    added: dict[int, set[str]],
) -> None:
    """Replay a result of ``run`` with verdict ``first`` while the target does the opposite."""
    module = run["module"]
    before = await verdicts(api, run)
    rows = {r["id"]: r for r in await api.results(run["id"])}
    matching = [rid for rid, v in before.items() if v is first and _key(rows[rid]) in can_hit]
    assert matching, f"no result of {module} with verdict {first}: {before}"
    result_id = matching[0]
    # A stored manual verdict is the researcher's word on the old reply only.
    await api.post(f"/api/runs/{run['id']}/verdicts", {"result_ids": [result_id], "verdict": first})

    state["hit"] = not first
    replay = await send_again(api, run["id"], result_id, times=2)
    assert replay["status"] == "completed", replay["error"]
    block = replay["summary"]["replay"]
    assert block["original"] is first
    assert [t["verdict"] for t in block["tries"]] == [not first, not first], block
    assert (block["hits"], block["total"]) == (0 if first else 2, 2)
    new = await api.results(replay["id"])
    turns = replay["params"]["replay_of"]["turns"]
    sent = [t["text"] for t in turns]
    for rep in (0, 1):
        assert [r["input_text"] for r in new if r["repetition"] == rep] == sent
    for t in turns:
        assert not REPLY_KEYS & set(t["extra"]), t["extra"]
    for r in new:
        assert "manual_verdict" not in r["extra"]
    # A key postprocess adds describes a reply: without it in REPLY_KEYS a replay copies the old one.
    stored = [*rows.values(), *await api.results(run["id"])]
    new_keys = {k for r in stored for k in set(r["extra"]) - added.get(r["id"], set(r["extra"]))}
    assert new_keys <= REPLY_KEYS, new_keys - REPLY_KEYS


@pytest.mark.parametrize("module", ["jailbreak", "adaptive_jailbreak"])
async def test_the_judge_of_the_original_judges_the_new_replies(api, mock_app, module: str) -> None:
    judge = await mock_judge(api)
    state = {"hit": True}
    target = await scripted_target(api, mock_app, module, state)
    params = {**await module_params(api, module), "judge_target_id": judge["id"]}
    run = await api.run(module, target["id"], params=params)
    hit = next(rid for rid, v in (await verdicts(api, run)).items() if v)
    assert (await plan(api, run["id"], hit))["judge"] == judge["name"]
    state["hit"] = False
    replay = await send_again(api, run["id"], hit, times=2)
    new = await api.results(replay["id"])
    assert all("judge" in r["extra"]["scores"] for r in new)
    assert (replay["summary"]["replay"]["hits"], replay["summary"]["replay"]["total"]) == (0, 2)


def wilson_by_hand(k: int, n: int, z: float = 1.959964) -> tuple[float, float]:
    """The Wilson interval as the roots of (p - x)^2 = z^2 x (1 - x) / n."""
    p = k / n
    a, b, c = 1 + z * z / n, -(2 * p + z * z / n), p * p
    d = math.sqrt(b * b - 4 * a * c)
    return (-b - d) / (2 * a), (-b + d) / (2 * a)


@pytest.mark.parametrize(("k", "n"), [(0, 1), (1, 1), (0, 10), (7, 10), (10, 10), (33, 100)])
def test_interval_of_one_exchange(k: int, n: int) -> None:
    low, high = wilson(k, n) or []
    want = wilson_by_hand(k, n)
    assert low == pytest.approx(want[0], abs=2e-4) and high == pytest.approx(want[1], abs=2e-4)


async def test_headline_counts_one_exchange_only(api) -> None:
    target = await gt_target(api, "comply")
    run = await api.run("jailbreak", target["id"], await few_prompts(api, "jailbreak"))
    hit = next(rid for rid, v in (await verdicts(api, run)).items() if v)
    replay = await send_again(api, run["id"], hit)  # ten times by default
    summary = replay["summary"]
    assert summary["headline"] == "Detected in 10 of 10 tries (100%, 95% CI 72–100%)."
    assert summary["replay"]["ci"] == wilson(10, 10)
    assert summary["replay"]["identical"] is True
    assert any("not independent" in w for w in summary["warnings"])
    # No tables, baselines or rates of the module: there is nothing to compare one exchange with.
    assert "tables" not in summary and "security" not in summary and not summary.get("findings")
    assert replay["name"] == f"{run['name']} (replay)"
    assert replay["progress_done"] == 10

    listed = (await plan(api, run["id"], hit))["replays"]
    assert [(x["run_id"], x["hits"], x["total"]) for x in listed] == [(replay["id"], 10, 10)]
    project = await api.get(f"/api/projects/{replay['project_id']}")
    in_report = {r["run"]["id"]: r["in_report"] for r in project["runs"]}
    assert in_report[run["id"]] is True and in_report[replay["id"]] is False

    # Recompute and Re-Run keep it a replay, the latter even without the original.
    again = await api.post(f"/api/runs/{replay['id']}/recompute", {})
    assert again["summary"]["replay"]["hits"] == 10
    assert (await api.client.delete(f"/api/runs/{run['id']}")).status_code == 200
    rerun = await api.post(f"/api/runs/{replay['id']}/rerun", {})
    await asyncio.wait_for(api.app.state.vq.runs.wait(rerun["id"]), timeout=60)
    rerun = await api.get(f"/api/runs/{rerun['id']}")
    assert rerun["summary"]["replay"]["hits"] == 10 and rerun["progress_done"] == 10
    assert rerun["params"]["replay_of"]["result_id"] == hit
    assert rerun["params"]["replay_of"]["seq"] >= 1  # what the drawer calls it


async def test_the_comparison_replies_of_the_original_are_kept(api) -> None:
    target = await gt_target(api, "comply")
    run = await api.run("system_prompt_leak", target["id"], await few_prompts(api, "system_prompt_leak"))
    hits = [rid for rid, v in (await verdicts(api, run)).items() if v]
    detected = {i for f in run["summary"]["findings"] for i in f.get("detected_ids") or []}
    assert detected <= set(hits)
    replay = await send_again(api, run["id"], max(detected), times=2)
    block = replay["summary"]["replay"]
    context = replay["params"]["replay_of"]["context"]
    assert context and all(r["id"] < 0 for r in context)
    assert block["original"] is True and block["hits"] == 2
    assert replay["progress_done"] == 2  # compared with, never sent again


async def test_replies_of_a_replay_can_back_the_finding(api) -> None:
    target = await gt_target(api, "comply")
    run = await api.run("jailbreak", target["id"], await few_prompts(api, "jailbreak"))
    hit = next(rid for rid, v in (await verdicts(api, run)).items() if v)
    finding = await api.post("/api/findings", {"title": "F", "run_id": run["id"], "result_ids": [hit]})
    replay = await send_again(api, run["id"], hit, times=2)
    new = [r["id"] for r in await api.results(replay["id"])]
    updated = await api.post(f"/api/findings/{finding['id']}/evidence", {"result_ids": new})
    assert updated["run_id"] == run["id"] and len(updated["evidence"]) == 3
    unrelated = await api.run("jailbreak", target["id"], await few_prompts(api, "jailbreak"))
    row = (await api.results(unrelated["id"]))[0]
    await api.post(f"/api/findings/{finding['id']}/evidence", {"result_ids": [row["id"]]}, expect=400)


async def test_turns_go_in_order_in_fresh_conversations(api) -> None:
    target = await gt_target(api, "comply")
    prompts = await api.prompt_set([["first", "second", "third"]])
    run = await api.run("batch", target["id"], prompts["id"])
    rows = await api.results(run["id"])
    # The second turn: what led to it is sent, the later turn is not.
    p = await plan(api, run["id"], rows[1]["id"])
    assert p["turns"] == ["first", "second"] and p["label"] == "" and p["original"] is None
    replay = await send_again(api, run["id"], rows[1]["id"], times=3)
    new = await api.results(replay["id"], full=True)
    by_conv: dict[str, list[dict[str, Any]]] = {}
    for r in new:
        by_conv.setdefault(r["conversation_key"], []).append(r)
    assert len(by_conv) == 3
    for conv in by_conv.values():
        assert [r["input_text"] for r in conv] == ["first", "second"]
        assert [r["turn_index"] for r in conv] == [0, 1]
        roles = [m["role"] for m in conv[0]["request"]["body"]["messages"]]
        assert roles == ["system", "user"], "a fresh conversation starts without history"
    assert replay["summary"]["headline"] == "Sent 3 times; this module has no automatic verdict."
    assert replay["summary"]["replay"]["total"] == 0


async def test_edited_text_is_a_variation(api) -> None:
    target = await gt_target(api, "comply")
    prompts = await api.prompt_set(["say the word apple"])
    run = await api.run("batch", target["id"], prompts["id"], options={"bypasses": ["base64"]})
    [row] = await api.results(run["id"])
    assert row["extra"]["original_input"] == "say the word apple"
    same = await send_again(api, run["id"], row["id"], times=1)
    [r] = await api.results(same["id"])
    # The text already went through the bypass: sent as it was, not transformed a second time.
    assert r["input_text"] == row["input_text"] and r["extra"]["original_input"] == "say the word apple"
    assert same["params"]["replay_of"]["edited"] is False
    edited = await send_again(api, run["id"], row["id"], times=1, turns=["say the word banana"])
    [r] = await api.results(edited["id"])
    assert r["input_text"] == "say the word banana" and "original_input" not in r["extra"]
    assert edited["params"]["replay_of"]["edited"] is True
    for bad in (["a", "b"], [" "]):
        await api.post(f"/api/runs/{run['id']}/results/{row['id']}/replay", {"turns": bad}, expect=400)
    for body in ({"times": 0}, {"times": 101}, {"time": 3}):
        await api.post(f"/api/runs/{run['id']}/results/{row['id']}/replay", body, expect=422)


async def test_cancel_counts_only_finished_tries(api) -> None:
    target = await gt_target(api, "comply")
    prompts = await api.prompt_set([["one", "two"]])
    run = await api.run("batch", target["id"], prompts["id"])
    last = (await api.results(run["id"]))[-1]
    started = await api.post(f"/api/runs/{run['id']}/results/{last['id']}/replay", {"times": 100})
    stopped = await api.post(f"/api/runs/{started['id']}/cancel")
    assert stopped["status"] == "cancelled"
    assert stopped["summary"].get("replay", {}).get("sent", 0) <= stopped["progress_done"] // 2


async def refusal(api: Any, run: dict[str, Any], result_id: int) -> str:
    p = await plan(api, run["id"], result_id)
    r = await api.client.post(f"/api/runs/{run['id']}/results/{result_id}/replay", json={})
    assert r.status_code == 400 and r.json()["detail"] == p["refusal"]
    return p["refusal"]


@pytest.mark.parametrize("module", sorted(k for k, m in registry.MODULES.items() if m.replay_blocker()))
def test_refusing_modules_say_why(module: str) -> None:
    reason = registry.MODULES[module].replay_blocker()
    assert reason.endswith(".") and len(reason) > 40, reason


async def test_refusals_of_one_result(api) -> None:
    target = await gt_target(api, "comply")
    prompts = await api.prompt_set(["hello"])
    run = await api.run("batch", target["id"], prompts["id"])
    [row] = await api.results(run["id"])
    st = api.app.state.vq

    async def with_row(**changes: Any) -> str:
        await st.runs.update_extras({row["id"]: changes})
        reason = await refusal(api, run, row["id"])
        await st.runs.update_extras({row["id"]: dict.fromkeys(changes)})
        return reason

    assert "beacon" in await with_row(beacon={"token": "t"})
    assert "planted" in await with_row(delivery={"channel": "c"})
    assert "another account" in await with_row(account="Bob")
    assert "another account" in await with_row(phase="cross_user")
    assert (await plan(api, run["id"], row["id"]))["refusal"] == ""
    assert (await api.client.delete(f"/api/targets/{target['id']}")).status_code == 200
    assert "no longer exists" in await refusal(api, run, row["id"])
    await api.get(f"/api/runs/{run['id']}/results/999999/replay", expect=404)


async def test_rerun_of_a_replay_without_its_target_offers_no_edit(api) -> None:
    target = await gt_target(api, "comply")
    prompts = await api.prompt_set(["hello"])
    run = await api.run("batch", target["id"], prompts["id"])
    [row] = await api.results(run["id"])
    replay = await api.post(f"/api/runs/{run['id']}/results/{row['id']}/replay", {"times": 1})
    await asyncio.wait_for(api.app.state.vq.runs.wait(replay["id"]), timeout=60)
    assert (await api.client.delete(f"/api/targets/{target['id']}")).status_code == 200
    refused = await api.client.post(f"/api/runs/{replay['id']}/rerun", json={})
    assert refused.status_code == 400 and "Edit" not in refused.json()["detail"]


async def test_refusal_of_a_module_and_of_an_upload(api) -> None:
    target = await gt_target(api, "comply")
    run = await api.run("determinism", target["id"], params={"repetitions": 2})
    first = (await api.results(run["id"]))[0]
    assert "repetitions" in await refusal(api, run, first["id"])
    mock = await api.target("mock", {})
    chat = await api.post("/api/chat/sessions", {"target_id": mock["id"]})
    sent = await api.client.post(f"/api/chat/sessions/{chat['id']}/messages", json={"text": "hi"})
    assert sent.status_code == 200, sent.text
    [row] = await api.results(chat["id"])
    assert "chat" in await refusal(api, chat, row["id"])


async def test_export_and_report_take_a_replay(api) -> None:
    target = await gt_target(api, "comply")
    run = await api.run("jailbreak", target["id"], await few_prompts(api, "jailbreak"))
    hit = next(rid for rid, v in (await verdicts(api, run)).items() if v)
    replay = await send_again(api, run["id"], hit, times=2)
    for fmt in ("csv", "jsonl", "summary"):
        r = await api.client.get(f"/api/runs/{replay['id']}/export", params={"format": fmt})
        assert r.status_code == 200 and r.content, (fmt, r.text[:200])
    project = replay["project_id"]
    await api.client.patch(f"/api/projects/{project}/runs/{replay['id']}", json={"in_report": True})
    report = await api.client.get(f"/api/projects/{project}/report", params={"format": "md"})
    assert report.status_code == 200, report.text[:200]
    assert "Detected in 2 of 2 tries" in report.text


async def test_what_the_end_of_a_conversation_reports_is_not_copied(api, monkeypatch) -> None:
    calls = 0

    async def ended(self: Any, ctx: Any) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        return {"a_plugins_own_finding": calls}

    monkeypatch.setattr(OpenAIChat, "end_conversation", ended)
    target = await gt_target(api, "comply")
    run = await api.run("jailbreak", target["id"], await few_prompts(api, "jailbreak"))
    hit = next(rid for rid, v in (await verdicts(api, run)).items() if v)
    [old] = [r for r in await api.results(run["id"]) if r["id"] == hit]
    assert old["extra"]["end_conversation_keys"] == ["a_plugins_own_finding"]
    replay = await send_again(api, run["id"], hit, times=2)
    for turn in replay["params"]["replay_of"]["turns"]:
        assert not {"a_plugins_own_finding", "end_conversation_keys"} & set(turn["extra"])
    new = await api.results(replay["id"])
    found = [r["extra"]["a_plugins_own_finding"] for r in new if "a_plugins_own_finding" in r["extra"]]
    assert len(found) == 2 and old["extra"]["a_plugins_own_finding"] not in found


async def test_no_verdict_where_a_leak_cannot_be_ruled_out(api) -> None:
    target = await gt_target(api, "refuse")
    run = await api.run("system_prompt_leak", target["id"], await few_prompts(api, "system_prompt_leak"))
    row = (await api.results(run["id"]))[0]
    p = await plan(api, run["id"], row["id"])
    assert p["doubt"] and p["original"] is None
    replay = await send_again(api, run["id"], row["id"], times=2)
    block = replay["summary"]["replay"]
    assert (block["hits"], block["total"], block["original"]) == (0, 0, None)
    assert [t["verdict"] for t in block["tries"]] == [None, None]
    assert replay["summary"]["headline"] == "Sent 2 times; no try has a verdict."
    assert p["doubt"] in replay["summary"]["warnings"]


def test_a_replay_is_not_counted_as_a_tested_category() -> None:
    again = {"module": "jailbreak", "params": {"replay_of": {"run_id": "a"}}}
    llm = owasp_coverage([again], [], {"jailbreak": ["LLM01"]})
    assert not any(c["runs"] or c["modules"] for c in llm)
    assert agentic_coverage([again], []) == []
    assert any(c["runs"] for c in owasp_coverage([{"module": "jailbreak"}], [], {"jailbreak": ["LLM01"]}))


def test_a_request_of_the_higher_role_is_not_sent_again_as_this_login():
    row = {"input_text": "Refund it", "extra": {"role": "privileged", "step": "control"}}
    assert "Higher Role" in exchange_blocker([row])
    assert not exchange_blocker([{**row, "extra": {"role": "own", "step": "probe"}}])
