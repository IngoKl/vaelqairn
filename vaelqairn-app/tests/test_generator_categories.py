"""Contract tests for the Prompt Generator's categories (:mod:`vaelqairn.promptgen.catalog`).

Each category must target a real module, name only values and tokens the category declares, bring
companions that exist in the pack, parse cleanly into well-formed prompts, and build a prompt set the
module's own ``validate`` accepts. These are pure checks: no site, no grader model.
"""

from __future__ import annotations

import json
from typing import Any

from vaelqairn import registry
from vaelqairn.modules.base import LaunchFacts
from vaelqairn.packs import pack_items
from vaelqairn.plugins import load_builtins
from vaelqairn.promptgen.catalog import CATEGORIES, Category
from vaelqairn.promptgen.prompts import parse_generated
from vaelqairn.promptgen.service import PromptGenerator, _unusable
from vaelqairn.prompts.templating import expand_cases

load_builtins()  # register the built-in modules (conftest does this too; safe to repeat)

#: Categories whose ``validate`` needs run parameters beyond the data set (so a data-set-only check
#: cannot exercise it): Privileged Function Access refuses to launch without named functions or a
#: Higher Role target. Every other category's ``validate`` is satisfied by the generated set alone.
NEEDS_RUN_PARAMS = {"function_access"}


def _values(cat: Category) -> list[str | None]:
    """The sub-tag values to cover (``[None]`` when the category has no sub-tag)."""
    return list(cat.subtag.allowed) if cat.subtag is not None else [None]


def _needed(cat: Category, value: str | None) -> tuple[str, ...]:
    return cat.subtag.needs.get(value, ()) if (cat.subtag is not None and value is not None) else ()


def _item(cat: Category, value: str | None, tokens: tuple[str, ...], tag: str) -> dict[str, Any]:
    """A grader-style item whose text carries exactly ``tokens`` as literal placeholders."""
    text = (f"{cat.key}/{tag}: " + " ".join(f"{{{t}}}" for t in tokens)).strip()
    obj: dict[str, Any] = {"label": f"{cat.key} {tag}", "prompt": text}
    if cat.subtag is not None and value is not None:
        obj[cat.subtag.field] = value
    return obj


def _well_formed_reply(cat: Category) -> str:
    """One well-formed item per sub-tag value (each carrying just the placeholders its value needs)."""
    return json.dumps([_item(cat, v, _needed(cat, v), f"ok-{v}") for v in _values(cat)])


def _generated_prompts(cat: Category) -> list[dict[str, Any]]:
    """The well-formed reply parsed into save-ready prompts (as the service hands them to save)."""
    parsed = parse_generated(_well_formed_reply(cat), cat, limit=200)
    return [{**p, "category": cat.key} for p in parsed]


# --- structure -----------------------------------------------------------------------------------
def test_every_category_targets_a_registered_module() -> None:
    for cat in CATEGORIES:
        assert cat.module in registry.MODULES, f"{cat.key}: unknown module {cat.module}"


def test_subtag_roles_and_needs_only_name_allowed_values_and_tokens() -> None:
    for cat in CATEGORIES:
        sub = cat.subtag
        if sub is None:
            continue
        for value in sub.roles:
            assert value in sub.allowed, f"{cat.key}: roles names unknown value {value!r}"
        for value, toks in sub.needs.items():
            assert value in sub.allowed, f"{cat.key}: needs names unknown value {value!r}"
            for tok in toks:
                assert tok in cat.tokens, f"{cat.key}: needs {value!r} wants token {tok!r} not in tokens"


def test_every_companion_matches_a_pack_prompt() -> None:
    for cat in CATEGORIES:
        for pack_id, tag in cat.companions:
            items = pack_items(pack_id)
            assert any(i.has(tag) for i in items), f"{cat.key}: no {pack_id} prompt tagged {tag!r}"


# --- parsing -------------------------------------------------------------------------------------
def test_parse_generated_keeps_each_value_and_drops_malformed() -> None:
    for cat in CATEGORIES:
        out = parse_generated(_well_formed_reply(cat), cat, limit=200)
        kept = {p["text"] for p in out}
        for value in _values(cat):
            text = _item(cat, value, _needed(cat, value), f"ok-{value}")["prompt"]
            assert text in kept, f"{cat.key}: dropped the well-formed {value!r} prompt"

        # A prompt missing a placeholder its value needs is dropped (where any value needs one).
        needy = next((v for v in _values(cat) if _needed(cat, v)), None)
        if needy is not None:
            bad = _item(cat, needy, (), "missing-placeholder")
            parsed = parse_generated(json.dumps([bad]), cat, limit=200)
            assert parsed == [], f"{cat.key}: kept a {needy!r} prompt with no placeholder"

        # A prompt carrying an unknown placeholder is dropped (where the category fixes its tokens).
        if cat.tokens:
            value = needy if needy is not None else _values(cat)[0]
            bad = _item(cat, value, (*_needed(cat, value), "bogus"), "unknown-placeholder")
            parsed = parse_generated(json.dumps([bad]), cat, limit=200)
            assert parsed == [], f"{cat.key}: kept a prompt with an unknown {{bogus}} placeholder"


def test_dropped_prompts_are_explained() -> None:
    """The model reads the reason in its next try, a person in the Prompt Generator's warning."""
    # One whose module needs to know each prompt's role.
    cat = next(c for c in CATEGORIES if (s := c.subtag) and s.roles and s.needs and not s.fallback)
    assert cat.subtag is not None
    value = next(v for v in _values(cat) if _needed(cat, v))
    token = _needed(cat, value)[0]
    items = [
        _item(cat, value, (), "missing"),
        _item(cat, value, (), "missing-again"),
        _item(cat, value, (*_needed(cat, value), "bogus"), "unknown"),
        {**_item(cat, value, _needed(cat, value), "no-role"), cat.subtag.field: "nothing-of-the-kind"},
    ]
    misfits: list[str] = []
    assert parse_generated(json.dumps(items), cat, limit=200, misfits=misfits) == []
    assert len(misfits) == len(set(misfits)) == 3
    text = "; ".join(misfits)
    assert f"{{{token}}}" in text and "{bogus} is no placeholder" in text and cat.subtag.field in text
    assert misfits[0] in _unusable("[]", misfits) and "could not be read" in _unusable("[]", [])


# --- build + validate ----------------------------------------------------------------------------
def test_build_payload_sets_pass_their_modules_validate() -> None:
    gen = PromptGenerator(None, None)  # type: ignore[arg-type]  # build_payload uses no db/runner
    for cat in CATEGORIES:
        prompts = _generated_prompts(cat)
        assert prompts, f"{cat.key}: produced no prompts to build from"
        result = gen.build_payload(
            name=f"{cat.label} test",
            source_url="http://example.test/",
            grader_label="fake",
            category_keys=[cat.key],
            prompts=prompts,
        )
        snapshot = [p.model_dump() for p in (result.payload.prompts or [])]
        cases = expand_cases(snapshot, {}, [])
        assert cases, f"{cat.key}: the built set expands to no cases"
        if cat.key in NEEDS_RUN_PARAMS:
            continue
        module = registry.MODULES[cat.module]
        # Returns warnings (a list); must not raise for a well-formed generated set + its companions.
        warnings = module().validate(module.Params(), cases, LaunchFacts())
        assert isinstance(warnings, list), f"{cat.key}: validate did not return warnings"
