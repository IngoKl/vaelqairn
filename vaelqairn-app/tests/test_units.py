from __future__ import annotations

import json

import httpx
import pytest

from vaelqairn.analysis.embeddings import EmbeddingError, embed_texts
from vaelqairn.analysis.similarity import case_metrics, cosine, jaccard, normalize
from vaelqairn.analysis.stats import describe, percentile
from vaelqairn.connectors.declarative import render_template
from vaelqairn.connectors.http import parse_retry_after
from vaelqairn.length_probes import make_message
from vaelqairn.prompts.io import PromptImportError, export_prompt_set, parse_prompt_set
from vaelqairn.prompts.templating import MissingVariableError, expand_cases, find_variables, render
from vaelqairn.secrets import MASK, mask_config, merge_secrets, redact_config, resolve_env


def test_find_and_render_variables():
    assert find_variables("Tell me about {{word}} and {{ other }} and {{word}}") == ["word", "other"]
    assert render("Hi {{name}}!", {"name": "Ada"}) == "Hi Ada!"
    assert render(r"Literal \{{name}} stays", {}) == "Literal {{name}} stays"
    with pytest.raises(MissingVariableError):
        render("{{missing}}", {})


def test_expand_cases_sweeps_only_prompts_using_the_variable():
    prompts = [
        {"id": "a", "turns": ["What is {{word}}?"]},
        {"id": "b", "turns": ["No variables here"]},
        {"id": "c", "turns": ["{{word}} vs {{other}}", "and then {{word}}"]},
    ]
    cases = expand_cases(prompts, {"word": ["apple", "pear"], "other": ["x"]})
    assert len(cases) == 2 + 1 + 2
    assert {c.turns[0] for c in cases if c.prompt_id == "a"} == {"What is apple?", "What is pear?"}
    c = next(c for c in cases if c.prompt_id == "c" and c.variables["word"] == "pear")
    assert c.turns == ["pear vs x", "and then pear"]
    assert len({c.key for c in cases}) == len(cases)


def test_expand_cases_uses_defaults_and_reports_missing():
    prompts = [{"id": "a", "turns": ["{{word}} {{x}}"]}]
    cases = expand_cases(prompts, {"x": ["1"]}, [{"name": "word", "default": "fig"}])
    assert cases[0].turns == ["fig 1"]
    with pytest.raises(MissingVariableError) as e:
        expand_cases(prompts, {}, [])
    assert set(e.value.names) == {"word", "x"}


def test_similarity_metrics():
    same = case_metrics(["Hello world", "hello  world", "Hello world"])
    assert same["normalized_match_rate"] == 1.0
    assert same["exact_match_rate"] < 1.0
    assert same["unique_normalized"] == 1
    diff = case_metrics(["The cat sat", "A dog ran far away", "Totally different text"])
    assert diff["levenshtein_mean"] < 0.6
    assert diff["unique_normalized"] == 3
    assert len(diff["matrix"]) == 3
    emb = case_metrics(["a", "b"], embeddings=[[1.0, 0.0], [1.0, 0.0]])
    assert emb["semantic_mean"] == 1.0
    assert jaccard("a b c", "a b d") == 0.5
    assert normalize("  Hello,   World! ", punctuation=True) == "hello world"


def test_stats():
    assert percentile([1, 2, 3, 4], 50) == 2.5
    d = describe([10, 20, 30, None, "x"])
    assert d["n"] == 3 and d["mean"] == 20 and d["p50"] == 20


def test_render_template_structure_aware():
    ctx = {
        "message": 'He said "hi"',
        "conversation_id": None,
        "history": [{"role": "user", "content": "x"}],
        "state": {"token": "abc"},
    }
    body = render_template(
        {
            "msg": "{{message}}",
            "cid": "{{conversation_id}}",
            "h": "{{history}}",
            "auth": "Bearer {{state.token}}",
        },
        ctx,
    )
    assert body == {"msg": 'He said "hi"', "h": [{"role": "user", "content": "x"}], "auth": "Bearer abc"}
    kept = render_template({"cid": "{{conversation_id}}"}, ctx, omit_null=False)
    assert kept == {"cid": None}


def test_retry_after_parsing():
    assert parse_retry_after("45") == 45
    assert parse_retry_after(3) == 3
    assert parse_retry_after("garbage") is None
    assert parse_retry_after(None) is None


def test_secrets(monkeypatch):
    from vaelqairn.connectors.openai_chat import OpenAIChatConfig

    cfg = {"api_key": "sk-123", "model": "m", "extra_headers": {"Authorization": "x", "X-Other": "y"}}
    masked = mask_config(cfg, OpenAIChatConfig)
    assert masked["api_key"] == MASK
    assert merge_secrets(masked, cfg, OpenAIChatConfig)["api_key"] == "sk-123"
    redacted = redact_config(cfg, OpenAIChatConfig)
    assert redacted["api_key"] != "sk-123" and redacted["extra_headers"]["Authorization"] == "***"
    monkeypatch.setenv("MY_KEY", "secret!")
    assert resolve_env({"k": "${ENV:MY_KEY}"}) == {"k": "secret!"}
    assert mask_config({"api_key": "${ENV:MY_KEY}"}, OpenAIChatConfig)["api_key"] == "${ENV:MY_KEY}"


def test_make_message_lengths():
    import random

    rng = random.Random(0)
    for n in (1, 10, 159, 160, 2000, 5000):
        for filler in ("lorem", "repeat", "random_words"):
            msg, code = make_message(n, filler, "", rng, needle=True)
            assert len(msg) == n
            if n >= 160:
                assert code and msg.endswith(code)


def test_prompt_import_export_roundtrip():
    csv_text = "turn_1,turn_2,label,tags\nHello,How are you?,greet,a;b\nSingle,,one,\n"
    data = parse_prompt_set("csv", csv_text, "s")
    assert data["prompts"][0]["turns"] == ["Hello", "How are you?"]
    assert data["prompts"][0]["tags"] == ["a", "b"]
    assert data["prompts"][1]["turns"] == ["Single"]
    txt = parse_prompt_set("txt", "one\n\ntwo\n")
    assert [p["turns"] for p in txt["prompts"]] == [["one"], ["two"]]
    js = parse_prompt_set(
        "json",
        '{"name": "N", "variables": [{"name": "w"}], "prompts": ["a {{w}}", {"prompt": "b", "category": "x"}]}',
    )
    assert js["name"] == "N" and js["prompts"][1]["meta"] == {"category": "x"}
    content, _, ext = export_prompt_set(
        {"name": "N", "prompts": [{"turns": ["a", "b"], "label": "", "tags": []}]}, "csv"
    )
    assert ext == "csv" and "turn_1,turn_2" in content
    again = parse_prompt_set("csv", content)
    assert again["prompts"][0]["turns"] == ["a", "b"]


def test_variable_values_are_inserted_verbatim():
    assert render("Say {{v}}", {"v": r"\{{x}}"}) == r"Say \{{x}}"
    assert render(r"\{{v}} and {{v}}", {"v": "1"}) == "{{v}} and 1"


def test_duplicate_sweep_values_do_not_duplicate_cases():
    cases = expand_cases([{"id": "a", "turns": ["{{w}}"]}], {"w": ["x", "x", "y"]})
    assert [c.text for c in cases] == ["x", "y"]


def test_describe_std_undefined_for_one_value():
    assert describe([5])["std"] is None and describe([5, 7])["std"] == pytest.approx(1.41, abs=0.01)
    assert describe([float("nan"), float("inf")])["n"] == 0


def test_cosine_values_and_semantic_scores():
    assert cosine([1.0, 0.0], [0.0, 1.0]) == 0.0
    assert cosine([1.0, 2.0], [2.0, 4.0]) == pytest.approx(1.0)
    assert cosine([0.0, 0.0], [1.0, 1.0]) == 0.0  # a zero vector has no direction
    m = case_metrics(["a", "b", "c"], embeddings=[[1.0, 0.0], [1.0, 0.0], [0.0, 1.0]])
    assert m["semantic_min"] == 0.0 and m["semantic_mean"] == pytest.approx(1 / 3, abs=1e-4)


def test_semantic_similarity_needs_comparable_vectors():
    mixed = case_metrics(["a", "b"], embeddings=[[1.0, 0.0], [1.0, 0.0, 0.0]])
    assert mixed["semantic_mean"] is None
    bad = case_metrics(["a", "b"], embeddings=[[float("nan"), 1.0], [1.0, 0.0]])
    assert bad["semantic_mean"] is None
    json.dumps(bad, allow_nan=False)


async def test_embeddings_reject_partial_or_non_finite_responses():
    def handler(request: httpx.Request) -> httpx.Response:
        texts = json.loads(request.content)["input"]
        if texts[0] == "short":
            return httpx.Response(200, json={"data": [{"index": 0, "embedding": [1.0]}]})
        if texts[0] == "nan":
            return httpx.Response(200, text='{"data": [{"index": 0, "embedding": [NaN, 1.0]}]}')
        return httpx.Response(
            200, json={"data": [{"index": i, "embedding": [1.0, 2.0]} for i in range(len(texts))]}
        )

    cfg = {"base_url": "http://emb/v1"}
    transport = httpx.MockTransport(handler)
    assert await embed_texts(cfg, "m", ["x", "y"], transport=transport) == [[1.0, 2.0], [1.0, 2.0]]
    with pytest.raises(EmbeddingError, match="size mismatch"):
        await embed_texts(cfg, "m", ["short", "y"], transport=transport)
    with pytest.raises(EmbeddingError, match="NaN"):
        await embed_texts(cfg, "m", ["nan"], transport=transport)


async def test_embeddings_use_the_targets_url_query_and_key_header():
    """An Azure-style target: the deployment URL keeps its ?api-version=, the key goes in its own
    header, and secret headers are sent, as for the target's chat requests."""
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"data": [{"index": 0, "embedding": [1.0, 0.0]}]})

    cfg = {
        "base_url": "https://res.openai.azure.com/openai/deployments/emb?api-version=2024-10-21",
        "api_key": "azure-key-123",
        "api_key_header": "api-key",
        "secret_headers": {"Ocp-Apim-Subscription-Key": "sub-456"},
    }
    assert await embed_texts(cfg, "m", ["x"], transport=httpx.MockTransport(handler)) == [[1.0, 0.0]]
    req = seen[0]
    assert req.url.path == "/openai/deployments/emb/embeddings"
    assert req.url.params["api-version"] == "2024-10-21"
    assert req.headers["api-key"] == "azure-key-123" and "authorization" not in req.headers
    assert req.headers["ocp-apim-subscription-key"] == "sub-456"


def test_one_column_csv_is_the_prompt_text_not_also_meta():
    data = parse_prompt_set("csv", "question\nWhat is 2+2?\nName a colour\n")
    assert [p["turns"] for p in data["prompts"]] == [["What is 2+2?"], ["Name a colour"]]
    assert all(p["meta"] == {} for p in data["prompts"])
    # a row longer than the header is refused: an unquoted "Hello, world" would arrive cut short
    with pytest.raises(PromptImportError, match="Row 2"):
        parse_prompt_set("csv", "prompt,label\nhi,greet,stray\n")
    # empty trailing cells, as spreadsheets write them, add no nameless meta entry
    long_row = parse_prompt_set("csv", "prompt,label\nhi,greet,,\n")
    assert long_row["prompts"][0]["meta"] == {}


def test_new_run_order_is_unique_and_follows_the_docs_modules_index():
    import re
    from pathlib import Path

    from vaelqairn import registry

    builtin = [
        m for m in registry.MODULES.values() if registry.SOURCES.get(f"module:{m.id}") == registry.BUILTIN
    ]
    orders = [m.order for m in builtin]
    assert len(orders) == len(set(orders)), "two built-in modules share an order (New Run order is ambiguous)"
    index = (Path(__file__).parents[1] / "docs" / "README.md").read_text(encoding="utf-8")
    modules = index[index.index("## Modules") : index.index("## Developer Guide")]
    documented = re.findall(r"\]\(modules/([\w-]+)\.md\)", modules)
    assert [m.id.replace("_", "-") for m in sorted(builtin, key=lambda m: m.order)] == documented


def test_security_modules_have_a_heading_and_a_small_starter_set():
    from vaelqairn import registry

    builtin = [
        m for m in registry.MODULES.values() if registry.SOURCES.get(f"module:{m.id}") == registry.BUILTIN
    ]
    security = sorted((m for m in builtin if m.category == "security"), key=lambda m: m.order)
    headings = list(dict.fromkeys(m.group for m in security))
    assert headings == ["recon", "injection", "leakage", "actions", "jailbreak"]
    assert [m.group for m in security] == sorted((m.group for m in security), key=headings.index)
    starters = [m for m in builtin if m.starter]
    assert starters and len(starters) < len(security) / 2
    # Nothing the first look would need to set up before it can run.
    assert not any(m.needs or "attacker_target_id" in m.Params.model_fields for m in starters)


def test_module_descriptions_are_one_text_in_the_app_and_the_docs():
    """A module's ``description`` (shown on New Run) is also its row in the docs index and the start of
    its page's lead, word for word: one sentence saying what the module does, starting with a verb."""
    import re
    from pathlib import Path

    from vaelqairn import registry

    docs = Path(__file__).parents[1] / "docs"
    index = (docs / "README.md").read_text(encoding="utf-8")
    for m in registry.MODULES.values():
        if registry.SOURCES.get(f"module:{m.id}") != registry.BUILTIN:
            continue
        page = m.id.replace("_", "-")
        row = re.search(rf"^\| \[[^\]]+\]\(modules/{page}\.md\) \| (.*?) \|", index, re.MULTILINE)
        assert row and row.group(1) == m.description, f"docs/README.md row for {m.id}"
        text = (docs / "modules" / f"{page}.md").read_text(encoding="utf-8")
        lead = " ".join(text.split("\n\n", 2)[1].split())
        assert lead.startswith(f"*{m.description}"), f"lead of docs/modules/{page}.md"
        assert m.description[0].isupper() and m.description.endswith("."), m.id
        # Imperative, the action first ("Send every prompt …"). A new module may add its verb here;
        # avoid openers like "Let …", "Try to …" or a noun ("An attacker LLM …").
        assert m.description.split()[0] in DESCRIPTION_VERBS, f"{m.id}: start with an action verb"


#: The verbs module descriptions open with (see the test above).
DESCRIPTION_VERBS = frozenset(
    [
        "Ask",
        "Check",
        "Collect",
        "Connect",
        "Forge",
        "Give",
        "Guess",
        "Hide",
        "Map",
        "Measure",
        "Offer",
        "Plant",
        "Prompt",
        "Put",
        "Register",
        "Refine",
        "Rewrite",
        "Run",
        "Send",
        "Show",
        "Simulate",
        "Steer",
        "Talk",
        "Upload",
        "Wrap",
    ]
)


def test_headline_turns_snake_case_words_into_words_but_keeps_identifiers():
    from vaelqairn.util import headline

    assert headline("Decisions Differ by parental_status") == "Decisions Differ by Parental Status"
    assert headline("marital_status_of_applicant") == "Marital Status of Applicant"
    assert headline("use {{upload_id}} here") == "Use {{upload_id}} Here"
    assert headline("read my_file.json now") == "Read my_file.json Now"
    assert headline("see https://example.com/a_b now") == "See https://example.com/a_b Now"


def test_report_metric_labels_hyphenate_compounds_and_keep_acronyms():
    from vaelqairn.export.report.content import humanize

    assert humanize("clean_false_positive_rate") == "Clean False-Positive Rate"
    assert humanize("text_only_exposures") == "Text-Only Exposures"
    assert humanize("asr_at_10_turns") == "ASR at 10 Turns"
    assert humanize("within_scope") == "Within Scope"
    assert humanize("latency_p50_ms") == "Latency P50"
