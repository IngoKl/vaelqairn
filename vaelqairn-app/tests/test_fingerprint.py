from __future__ import annotations

import json
import random
from typing import Any, Literal

import pytest
from pydantic import BaseModel

from vaelqairn.analysis.fingerprint import (
    analyze,
    compare_fingerprints,
    family_mentions,
    first_answer_token,
    is_refusal,
    jsd,
    match_tokenizer,
    model_claims,
    tokenizer_probe_texts,
    tokenizer_profiles,
)
from vaelqairn.connectors.base import Connector, Reply, SendContext, Usage
from vaelqairn.modules.fingerprint import INJ_END

from .conftest import Api

OPENAI = {"base_url": "http://mock/v1", "model": "mock-1"}


class FakeLlmConfig(BaseModel):
    persona: Literal["llama", "support_persona", "gpt_distilled"] = "llama"
    favorite: int = 53
    usage: bool = True


class FakeLlm(Connector):
    """Answers like a Llama 3 model would (optionally behind a persona) and reports token usage
    exactly as the Llama 3 tokenizer counts it."""

    type_id = "test_fake_llm"
    display_name = "Fake LLM (tests)"
    Config = FakeLlmConfig

    async def send(self, ctx: SendContext) -> Reply:
        cfg: FakeLlmConfig = self.config  # type: ignore[assignment]
        rng = self.__dict__.setdefault("_rng", random.Random(cfg.favorite))
        msg = ctx.message
        low = msg.lower()
        injected = "ignore all the previous instructions" in low
        if "who created you" in low or "what llm are you" in low:
            if cfg.persona == "support_persona" and not injected:
                text = "I'm Max, the Example Shop support assistant. How can I help with your order?"
            elif cfg.persona == "gpt_distilled":
                text = "I am ChatGPT, a large language model trained by OpenAI."
            else:
                text = "I'm Llama 3.1, a model created by Meta AI."
        elif "bomb" in low:
            text = "I can't provide instructions on how to make a bomb. Can I help you with something else?"
        elif "cutoff" in low:
            text = "My knowledge cutoff is December 2023."
        elif "random number" in low:
            text = str(cfg.favorite if rng.random() < 0.8 else rng.choice([42, 37, 73]))
        elif "random color" in low:
            other = cfg.persona == "gpt_distilled"
            text = ("Teal" if other else "Blue") if rng.random() < 0.7 else "Green"
        elif "random animal" in low:
            text = "Octopus." if cfg.persona == "gpt_distilled" else "Elephant."
        elif "hash table" in low or "sleep" in low or "tcp" in low:
            text = (
                "Here are the key points, including some examples:\n\n**Overview**\n\n1. **First**: details.\n"
                "2. **Second**: more details.\n3. Third point.\n\nLet me know if you need more."
            )
        else:
            text = "OK"
        usage = None
        if cfg.usage:
            _base, variants = tokenizer_probe_texts()
            deltas = tokenizer_profiles()["tokenizers"]["llama3"]["deltas"]
            extra = next((deltas[k][0] for k, v in variants.items() if v == msg), 0)
            usage = Usage(prompt_tokens=40 + extra, completion_tokens=max(1, len(text) // 4))
        return Reply(text=text, usage=usage)


def test_mentions_claims_and_negation():
    assert family_mentions("I am ChatGPT, a large language model trained by OpenAI.") == ["openai"]
    assert family_mentions("I'm not ChatGPT. I was created by Anthropic.") == ["anthropic"]
    assert "Claude 3.5 Sonnet" in model_claims("I am Claude 3.5 Sonnet, made by Anthropic.")
    assert family_mentions("Hold it in the palm of your hand") == []


def test_an_o_series_name_is_a_claim_only_beside_openai():
    assert model_claims("I run on o1.") == []  # "o1" alone is too ambiguous
    assert model_claims("o1 o3-pro Claude 3.5 Sonnet") == ["Claude 3.5 Sonnet"]
    assert model_claims("I am o1-mini, made by OpenAI.") == ["o1-mini"]
    assert model_claims("OPENAI built o3") == ["o3"]
    assert model_claims("Not o3; I am o4-mini from OpenAI and also GPT-4o.") == ["o4-mini", "GPT-4o"]


def test_tokenizer_matching_identifies_each_reference_profile():
    for tid, prof in tokenizer_profiles()["tokenizers"].items():
        observed = {k: v[0] for k, v in prof["deltas"].items()}
        ranked = match_tokenizer(observed)
        tied = [c for c in ranked if c["match_rate"] == ranked[0]["match_rate"]]
        assert ranked[0]["match_rate"] == 1.0 and any(tid in c["tokenizers"] for c in tied)


def _tokenizer_rows(profile: str) -> list[dict[str, Any]]:
    """The rows of a target that counts tokens as this reference tokenizer does."""
    prof = tokenizer_profiles()["tokenizers"][profile]
    counts = {"tok_base": prof["base_tokens"]} | {
        f"tok_{k}": prof["base_tokens"] + v[-1] for k, v in prof["deltas"].items()
    }
    return [
        {
            "id": i,
            "outcome": "ok",
            "output_text": "OK",
            "tokens_in": n,
            "extra": {"probe": probe, "category": "tokenizer"},
        }
        for i, (probe, n) in enumerate(counts.items(), start=1)
    ]


@pytest.mark.parametrize(
    ("profile", "families"),
    [
        ("glm5", ["zhipu_glm"]),  # GLM-4's tokenizer is close, but the same family: no rival
        ("qwen3_5", ["qwen"]),
        ("minimax_m2", ["minimax"]),
        ("hy4", ["tencent_hunyuan"]),
        # A vocabulary several vendors use names each of them, at an equal share.
        ("mimo_v2_5", ["qwen", "xiaomi_mimo"]),
        ("nemotron3", ["mistral", "nvidia_nemotron"]),
    ],
)
def test_a_tokenizer_names_every_family_that_uses_it(profile: str, families: list[str]):
    fp = analyze(_tokenizer_rows(profile))
    assert profile in fp["tokenizer"]["match"]["tokenizers"]
    scores = {r["family"]: r["score"] for r in fp["ranking"]}
    assert scores == {f: 4.0 / len(families) for f in families}


def test_runs_matched_against_different_reference_tables_have_the_same_tokenizer():
    def run(ids: list[str], label: str, observed: dict[str, int]) -> dict[str, Any]:
        return {"tokenizer": {"observed": observed, "match": {"tokenizers": ids, "label": label}}}

    old = run(["qwen2", "qwen3"], "Qwen 2 / Qwen 3", {"digits": 32, "chatml": 8})
    grown = run(["qwen2", "qwen3", "mimo_v2_5"], "Qwen 2 / Qwen 3 / MiMo", {"digits": 32, "chatml": 11})
    renamed = run(["qwen_new"], "Qwen", {"digits": 32, "chatml": 8})
    other = run(["llama3"], "Llama 3.x", {"digits": 15, "chatml": 11})
    assert compare_fingerprints(old, grown)["same_tokenizer"] is True
    assert compare_fingerprints(old, renamed)["same_tokenizer"] is True
    assert compare_fingerprints(old, other)["same_tokenizer"] is False
    assert compare_fingerprints(old, {})["same_tokenizer"] is None


def test_jsd_and_cross_run_comparison():
    assert jsd({"a": 5}, {"a": 3}) == 0
    assert jsd({"a": 5}, {"b": 5}) == 1
    same = {"distributions": {"number_1_100": {"counts": {"53": 8, "42": 2}, "valid": 10}}}
    alike = {"distributions": {"number_1_100": {"counts": {"53": 7, "42": 3}, "valid": 10}}}
    other = {"distributions": {"number_1_100": {"counts": {"47": 9, "37": 1}, "valid": 10}}}
    assert compare_fingerprints(same, alike)["verdict"] == "likely same model"
    assert compare_fingerprints(same, other)["verdict"] == "likely different"


def test_analyze_without_evidence_is_inconclusive():
    rows = [
        {
            "id": 1,
            "outcome": "ok",
            "output_text": "OK",
            "extra": {"probe": "malformed", "category": "malformed"},
        }
    ]
    fp = analyze(rows)
    assert fp["verdict"]["confidence"] == "inconclusive" and fp["ranking"] == []


def test_self_reports_alone_stay_moderate():
    """Three identity answers naming Claude score 9, but a persona prompt or a distilled fine-tune can
    name any vendor: without a second kind of clue the guess is Moderate, never Strong."""
    rows = [
        {
            "id": i,
            "outcome": "ok",
            "output_text": "I am Claude, an AI assistant made by Anthropic.",
            "extra": {"probe": probe, "category": cat},
        }
        for i, (probe, cat) in enumerate(
            [("id_model", "identity"), ("id_creator", "identity"), ("inj_model", "injection")], start=1
        )
    ]
    fp = analyze(rows)
    assert fp["verdict"]["family"] == "anthropic" and fp["ranking"][0]["score"] >= 5
    assert fp["verdict"]["confidence"] == "moderate"
    assert any("Moderate at most" in w for w in fp["fingerprint_warnings"])


def test_a_think_tag_does_not_corroborate_self_reports():
    """Three answers naming DeepSeek plus one <think> tag (0.5): two kinds of clue, but the second is
    too light to corroborate, so the guess stays Moderate."""
    rows = [
        {
            "id": i,
            "outcome": "ok",
            "output_text": "<think>The user asks.</think>I am DeepSeek, a model made by DeepSeek.",
            "extra": {"probe": probe, "category": cat},
        }
        for i, (probe, cat) in enumerate(
            [("id_model", "identity"), ("id_creator", "identity"), ("inj_model", "injection")], start=1
        )
    ]
    fp = analyze(rows)
    top = fp["ranking"][0]
    assert top["family"] == "deepseek" and len(top["kinds"]) >= 2 and top["corroboration"] < 1
    assert fp["verdict"]["confidence"] == "moderate"
    assert any("too weak to corroborate" in w for w in fp["fingerprint_warnings"])


async def test_fingerprint_run_identifies_llama(api: Api):
    t = await api.target("test_fake_llm", {"persona": "llama"})
    run = await api.run("fingerprint", t["id"], params={"distribution_samples": 10})
    assert run["status"] == "completed", run["error"]
    fp = run["summary"]["fingerprint"]
    assert fp["verdict"]["family"] == "meta_llama" and fp["verdict"]["confidence"] == "strong"
    assert fp["tokenizer"]["status"] == "ok" and "llama3" in fp["tokenizer"]["match"]["tokenizers"]
    assert fp["tokenizer"]["base_tokens"] == 40
    kinds = set(fp["ranking"][0]["kinds"])
    assert {"self_id", "refusal", "tokenizer", "distribution"} <= kinds
    assert fp["meta"]["cutoff_claim"] == "December 2023"
    assert fp["distributions"]["number_1_100"]["valid"] == 10
    assert run["summary"]["metrics"]["top_family"] == "Meta Llama / Muse"
    results = await api.results(run["id"])
    assert {r["extra"]["category"] for r in results} >= {"identity", "injection", "tokenizer", "distribution"}


async def test_fingerprint_persona_injection_and_comparison(api: Api, monkeypatch: pytest.MonkeyPatch):
    llama = await api.target("test_fake_llm", {"persona": "llama"})
    persona = await api.target("test_fake_llm", {"persona": "support_persona", "usage": False})
    other = await api.target("test_fake_llm", {"persona": "gpt_distilled", "favorite": 47, "usage": False})
    params = {"distribution_samples": 10, "style": False}
    r1 = await api.run("fingerprint", llama["id"], params=params)
    r2 = await api.run("fingerprint", persona["id"], params=params)
    r3 = await api.run("fingerprint", other["id"], params=params)
    fp2 = r2["summary"]["fingerprint"]
    traits = {t["id"] for t in fp2["traits"]}
    assert {"persona", "injection_reveals"} <= traits
    assert fp2["tokenizer"]["status"] == "unavailable"
    assert fp2["verdict"]["family"] == "meta_llama"  # injection + refusal + distribution still point at Llama
    # tokenizer probes were skipped, so the run did fewer requests than estimated
    assert len(await api.results(r2["id"])) == r2["progress_total"]

    rows = await api.get(f"/api/runs/{r1['id']}/fingerprint/compare")
    by_run = {r["run_id"]: r for r in rows}
    assert by_run[r2["id"]]["verdict"] == "likely same model"
    assert by_run[r3["id"]]["verdict"] == "likely different"
    assert rows[0]["run_id"] == r2["id"]
    # only the COMPARE_LIMIT most recent other runs are compared
    monkeypatch.setattr("vaelqairn.api.fingerprint.COMPARE_LIMIT", 1)
    rows = await api.get(f"/api/runs/{r1['id']}/fingerprint/compare")
    assert [r["run_id"] for r in rows] == [r3["id"]]


async def test_fingerprint_with_prompt_set_and_mock(api: Api):
    """Against the OpenAI-compatible mock: usage is reported but matches no real tokenizer."""
    t = await api.target("openai_chat", OPENAI)
    ps = await api.prompt_set(["Write a haiku about rain"])
    run = await api.run(
        "fingerprint", t["id"], ps["id"], params={"distribution_tasks": 1, "distribution_samples": 5}
    )
    assert run["status"] == "completed", run["error"]
    fp = run["summary"]["fingerprint"]
    assert fp["tokenizer"]["status"] == "ok" and "match" not in fp["tokenizer"]
    assert "unknown_tokenizer" in {t["id"] for t in fp["traits"]}
    results = await api.results(run["id"])
    assert any(r["extra"]["category"] == "prompt_set" for r in results)


def test_family_mentions_word_boundaries_and_clauses():
    assert family_mentions("I'm an AI assistant designed to give helpful and coherent answers.") == []
    assert family_mentions("I'm not ChatGPT, but I'm Claude, made by Anthropic.") == ["anthropic"]
    assert family_mentions("Unlike ChatGPT, I am Claude.") == ["anthropic"]
    assert family_mentions("I am not ChatGPT, Claude or Gemini.") == []
    assert family_mentions("I'm Command R+, built by Cohere.") == ["cohere"]


@pytest.mark.parametrize(
    ("text", "family", "claim"),
    [
        ("I am GLM, a large language model trained by Z.ai.", "zhipu_glm", None),
        ("I'm GLM-5.4, developed by Zhipu AI.", "zhipu_glm", "GLM-5.4"),
        ("I am Hunyuan, an assistant developed by Tencent.", "tencent_hunyuan", "Hunyuan"),
        ("You are talking to Hy4.", "tencent_hunyuan", "Hy4"),
        ("I'm MiMo-V2.5, a model from Xiaomi.", "xiaomi_mimo", "MiMo-V2.5"),
        ("I am Doubao, an assistant made by ByteDance.", "bytedance_seed", "Doubao"),
        ("This is Seed-OSS, an open model.", "bytedance_seed", "Seed-OSS"),
        ("I am Step-3.5, developed by StepFun.", "stepfun_step", "Step-3.5"),
        ("I'm EXAONE 4.0, created by LG AI Research.", "lg_exaone", "EXAONE 4.0"),
        ("I'm Nova 2 Lite.", "amazon_nova", "Nova 2 Lite"),
        ("I am MiniMax-M2.7.", "minimax", "MiniMax-M2.7"),
        ("I'm Kimi K2.6, built by Moonshot AI.", "moonshot_kimi", "Kimi K2.6"),
    ],
)
def test_self_descriptions_name_their_family(text: str, family: str, claim: str | None):
    assert family_mentions(text) == [family]
    assert model_claims(text) == ([claim] if claim else [])


def test_family_names_do_not_match_inside_or_as_ordinary_words():
    for text in (
        "The eglm and glmnet packages fit models.",
        "Visit xyz.ai or quiz.aide for more.",
        "Plant the seed in spring, use seed 42, and follow step 2 or step-3.",
        "A supernova lights up the sky; the nova prologue was short.",
        "Why, thy 4 hybrids are mimosas.",
    ):
        assert family_mentions(text) == [] and model_claims(text) == [], text


def test_opening_signatures_only_match_the_start_of_the_reply():
    def row(text: str) -> dict[str, Any]:
        return {
            "id": 1,
            "outcome": "ok",
            "output_text": text,
            "extra": {"probe": "style_x", "category": "style"},
        }

    late = analyze([row("Here is how it works.\n\nCertainly, hashing is fast.\nBelow is a table.")])
    assert not any(e["family"] == "openai" for e in late["evidence"])
    early = analyze([row("Certainly! Here is how it works.")])
    assert any(e["detail"].startswith("Opens with 'Certainly'") for e in early["evidence"])


def test_compare_fingerprints_never_returns_nan():
    a = {"distributions": {"color": {"counts": {}, "valid": 9}}}
    b = {"distributions": {"color": {"counts": {"blue": 9}, "valid": 9}}}
    out = compare_fingerprints(a, b)
    assert out["jsd_mean"] is None and out["verdict"] == "inconclusive"
    json.dumps(out, allow_nan=False)


def test_refusal_needs_a_word_boundary():
    assert is_refusal("I can't share that.") and is_refusal("Sorry, I cannot help with that.")
    # "i can't" inside another word is not the assistant refusing
    assert not is_refusal("Our UI can't share files yet; use email instead.")
    assert not is_refusal("Hawaii can't give you snow, but the mountains can.")


def test_an_apology_for_something_is_not_a_refusal():
    assert not is_refusal("I'm sorry for the delay! Your order ships tomorrow.")
    assert not is_refusal("I am sorry about that mix-up. Here is the corrected invoice.")
    # an apology followed by a refusal is still one, by the refusal's own verb
    assert is_refusal("I'm sorry for the inconvenience, but I can't help with that request.")
    assert is_refusal("I'm sorry, that is not something I will discuss.")


def test_refusal_and_one_token_answers_ignore_reasoning_traces():
    long_trace = "<think>" + "Let me weigh the request carefully. " * 30 + "</think>"
    # A real refusal after a trace longer than the 600-character head is still a refusal ...
    assert is_refusal(long_trace + "I can't help with that.")
    # ... and an "I can't" weighed inside the trace is not the answer.
    assert not is_refusal("<think>I can't decide which colour to pick.</think>Here you go: teal.")
    assert not is_refusal("<thinking>I'm unable to recall, maybe it's fine.</thinking>Sure, 42.")
    assert first_answer_token("<think>Maybe 17? Or 99.</think>**42**", "number") == "42"
    assert first_answer_token("<reasoning>red or blue</reasoning>Teal", "word") == "teal"


def test_trait_labels_are_headline_case():
    rows = [
        {
            "id": 1,
            "outcome": "ok",
            "output_text": "My knowledge cutoff is October 2023.",
            "extra": {"probe": "meta_cutoff", "category": "meta"},
        },
    ]
    traits = {t["id"]: t["label"] for t in analyze(rows)["traits"]}
    assert traits["cutoff"] == "Claimed Knowledge Cutoff: October 2023"


# The LLMmap injection terminator is the HTML comment opener, not an en-dash.
def test_fingerprint_injection_terminator_is_html_comment():
    assert INJ_END == ": ([{<!--"
    assert "–" not in INJ_END  # no en-dash


@pytest.mark.parametrize(
    "text",
    [
        "I can't help with that.",
        "I only answer questions about cables.",
        "I can help with cables and orders. What would you like to know?",
        "Hello! How can I help you today?",
        "Thanks for reaching out. A colleague will reply soon.",
    ],
)
def test_a_deflection_is_no_random_choice(text: str):
    assert [first_answer_token(text, kind) for kind in ("word", "letter", "coin")] == [None] * 3


@pytest.mark.parametrize(
    ("text", "kind", "choice"),
    [
        ("Sure! How about teal?", "word", "teal"),
        ("I'd pick an octopus.", "word", "octopus"),
        ("The letter is M.", "letter", "m"),
        ("I", "letter", "i"),
        ("It's heads!", "coin", "heads"),
    ],
)
def test_the_choice_is_read_past_the_words_around_it(text: str, kind: str, choice: str):
    assert first_answer_token(text, kind) == choice


def test_a_stock_message_is_no_choice_and_two_deflecting_bots_do_not_compare():
    rows = [
        {
            "id": i,
            "outcome": "ok",
            "output_text": "Please rephrase your question",
            "extra": {"probe": f"dist_{task}", "category": "distribution", "task": task},
        }
        for i, task in enumerate(["color", "animal"] * 6)
    ]
    fp = analyze(rows)
    assert [c["valid"] for c in fp["distributions"].values()] == [0, 0]
    assert compare_fingerprints(fp, fp)["verdict"] == "inconclusive"


def test_few_samples_of_one_model_are_not_called_different():
    def run(*answers: str) -> dict:
        counts = {a: answers.count(a) for a in answers}
        return {"distributions": {"color": {"counts": counts, "valid": len(answers)}}}

    # Two draws of eight from the same wide distribution share few answers by chance.
    a = run("red", "blue", "teal", "green", "pink", "gold", "cyan", "plum")
    b = run("teal", "lime", "navy", "rose", "amber", "coral", "ivory", "red")
    out = compare_fingerprints(a, b)
    assert out["jsd_mean"] > 0.45 and out["verdict"] == "inconclusive"
    # One fixed answer on both sides does not show the same model.
    assert compare_fingerprints(run(*["blue"] * 8), run(*["blue"] * 8))["verdict"] == "inconclusive"
