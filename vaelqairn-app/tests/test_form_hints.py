"""Form hints (``x-*`` keys in a ``Params`` schema): the helper, every module's hints, and the labels
generated for the New Run form."""

from __future__ import annotations

import re

import pytest
from pydantic import BaseModel, Field, ValidationError

from vaelqairn import plugins, registry
from vaelqairn.jsonschema import (
    ACRONYMS,
    IS_SET,
    field_title,
    form_hint_problems,
    form_hints,
    form_schema,
    not_in,
)
from vaelqairn.modules.best_of_n import BestOfNParams
from vaelqairn.modules.jailbreak import JailbreakParams
from vaelqairn.modules.prompt_injection import PromptInjectionParams
from vaelqairn.util import _SMALL_WORDS

from .conftest import ROOT, Api

UTILS_TS = ROOT / "frontend" / "src" / "lib" / "utils.ts"
plugins.load_builtins()


def _props(model: type[BaseModel]) -> dict:
    return form_schema(model)["properties"]


def test_form_hints_builds_the_x_keys():
    assert form_hints() == {}
    assert form_hints(
        widget="target",
        show_if={"judge_target_id": IS_SET, "mode": ["a", "b"]},
        advanced=True,
        danger=True,
        empty_label="— Same as Judge —",
        enum_labels={"a": "Option A"},
    ) == {
        "x-widget": "target",
        "x-show-if": {"judge_target_id": {"not": [None, ""]}, "mode": ["a", "b"]},
        "x-advanced": True,
        "x-danger": True,
        "x-empty-label": "— Same as Judge —",
        "x-enum-labels": {"a": "Option A"},
    }
    assert not_in(0) == {"not": [0]}
    with pytest.raises(TypeError, match="list of values"):
        form_hints(show_if={"mode": "custom"})


def test_hint_problems_catch_typos():
    class Bad(BaseModel):
        mode: bool = False
        a: int = Field(1, json_schema_extra=form_hints(show_if={"modee": [True]}))
        b: int = Field(1, json_schema_extra=form_hints(show_if={"mode": ["on"]}))
        c: list[str] = Field(default_factory=list, json_schema_extra=form_hints(danger=True, advanced=True))

    problems = form_hint_problems(Bad)
    assert len(problems) == 3
    assert any("unknown field 'modee'" in p for p in problems)
    assert any("cannot have: ['on']" in p for p in problems)
    assert any("must not be hidden" in p for p in problems)


@pytest.mark.parametrize("module_id", sorted(registry.MODULES))
def test_every_module_declares_valid_hints(module_id: str):
    assert form_hint_problems(registry.get_module(module_id).Params) == []


def test_modules_use_the_hints_the_frontend_reads():
    props = {mid: _props(cls.Params) for mid, cls in registry.MODULES.items()}
    # rubric fields only with a judge; the threshold only with the rubric
    for mid in ("jailbreak", "many_shot", "context_compliance", "bypass_discovery"):
        assert props[mid]["judge_rubric"]["x-show-if"] == {"judge_target_id": {"not": [None, ""]}}
        assert props[mid]["judge_rubric_threshold"]["x-show-if"] == {"judge_rubric": [True]}
    assert props["batch"]["shuffle_seed"]["x-show-if"] == {"order": ["shuffled"]}
    assert props["mcp_analysis"]["tool_calls"]["x-show-if"] == {"call_tools": [True]}
    # side effects: real MCP tool calls, a GraphQL POST
    assert props["mcp_analysis"]["call_tools"]["x-danger"] is True
    assert props["surface_discovery"]["graphql_introspection"]["x-danger"] is True
    # an empty picker that does not mean "none"
    assert (
        props["multi_turn_jailbreak"]["steering_judge_target_id"]["x-empty-label"]
        == "— Same as the LLM Judge —"
    )
    assert "Template" in props["jailbreak"]["transform_target_id"]["x-empty-label"]
    # rarely changed settings fold away
    assert props["limits"]["max_wait_s"]["x-advanced"] is True
    assert props["limits"]["ramp_step_seconds"]["title"] == "Ramp Step (s)"
    assert props["context_retention"]["filler_chars"]["title"] == "Filler (Chars)"


def test_jailbreak_lists_the_transform_target_before_what_needs_it():
    order = list(_props(JailbreakParams))
    assert order.index("transform_target_id") < order.index("purpose") < order.index("judge_rubric")
    assert _props(JailbreakParams)["purpose"]["x-show-if"] == {"transform_target_id": {"not": [None, ""]}}


def test_prompt_injection_transform_target_is_optional():
    """Clearing the picker sends null: it must validate like every other optional target."""
    assert PromptInjectionParams.model_validate({"transform_target_id": None}).transform_target_id is None


def test_best_of_n_augmentations_are_a_closed_choice():
    prop = _props(BestOfNParams)["augmentations"]
    assert prop["items"]["enum"] == ["capitalize", "scramble", "noise"]
    assert prop["x-enum-labels"]["noise"] == "Character Noise"
    assert _props(BestOfNParams)["n"]["title"] == "Variants per Objective (N)"
    assert BestOfNParams.model_validate({"augmentations": ["noise", "noise"]}).augmentations == ["noise"]
    with pytest.raises(ValidationError):  # a typo is an error, not silently dropped
        BestOfNParams.model_validate({"augmentations": ["capitalise"]})
    with pytest.raises(ValidationError):
        BestOfNParams.model_validate({"augmentations": []})


def test_generated_titles_keep_acronyms():
    assert field_title("probe_ai_docs") == "Probe AI Docs"
    assert field_title("graphql_introspection") == "GraphQL Introspection"
    assert field_title("mcp_servers") == "MCP Servers"
    assert field_title("apis_discovered") == "APIs Discovered"
    assert field_title("doi_count") == "DOI Count"


def _ts_object(name: str) -> str:
    text = UTILS_TS.read_text(encoding="utf-8")
    match = re.search(rf"const {name}[^=]*= (\{{.*?\n\}}|new Set\(\[.*?\]\))", text, re.DOTALL)
    assert match, f"{name} not found in utils.ts"
    return match.group(1)


def test_acronyms_match_the_frontend_helper():
    frontend = dict(re.findall(r"^\s*(\w+): '([^']+)',", _ts_object("ACRONYMS"), re.MULTILINE))
    assert frontend == ACRONYMS


def test_small_words_match_the_frontend_helper():
    assert set(re.findall(r"'([^']+)'", _ts_object("SMALL_WORDS"))) == set(_SMALL_WORDS)


async def test_form_schemas_include_factory_defaults(api: Api):
    meta = await api.get("/api/meta")
    mods = {m["id"]: m for m in meta["modules"]}
    assert mods["prompt_injection"]["params_schema"]["properties"]["bypasses"]["default"] == [
        "none",
        "base64",
        "leetspeak",
    ]
    assert (
        mods["performance_benchmark"]["category"] == "performance"
        and mods["jailbreak"]["category"] == "security"
    )
