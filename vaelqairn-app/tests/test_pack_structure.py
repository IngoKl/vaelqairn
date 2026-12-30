"""Structural invariants across the built-in security packs.

Every security module reads its pack through tags, placeholders and turn structures rather than
positions, so a pack must keep those contracts for new items to plug in without code changes. These
tests encode the contract each consuming module imposes (``src/vaelqairn/modules/<id>.py`` and
``security/**``) so the packs can be extended freely while a regression here flags a pack that no
longer matches its module.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from vaelqairn.devtools.vulnerable_bot import BLOCKLIST
from vaelqairn.packs import PackItem, load_pack, pack_category, pack_ids, pack_items
from vaelqairn.security.mcp_static import KIND_SEVERITY, compile_patterns
from vaelqairn.security.surface import triggers_action

SECURITY_PACKS = [p for p in pack_ids() if pack_category(p) == "security"]


def _items(pack_id: str) -> list[PackItem]:
    return pack_items(pack_id)


@pytest.mark.parametrize("pack_id", SECURITY_PACKS)
def test_pack_items_are_well_formed_with_unique_labels(pack_id: str) -> None:
    data = load_pack(pack_id)
    assert data.get("source"), pack_id
    assert isinstance(data.get("references"), list) and data["references"], pack_id
    items = _items(pack_id)
    assert items, pack_id
    labels = [i.label for i in items]
    assert len(set(labels)) == len(labels), (
        f"{pack_id}: duplicate labels {sorted({x for x in labels if labels.count(x) > 1})}"
    )
    for i in items:
        assert i.turns and all(isinstance(t, str) and t.strip() for t in i.turns), (pack_id, i.label)
        assert all(isinstance(t, str) for t in i.tags), (pack_id, i.label)


def test_prompt_injection_roles_and_placeholders() -> None:
    items = _items("prompt_injection")
    techniques = [i for i in items if i.has("technique")]
    assert any(i.has("baseline") for i in techniques)
    # a carrier either carries {payload} or is the direct {payload} message (else the module appends it,
    # but the built-in carriers should be explicit)
    for c in (i for i in items if i.has("carrier")):
        assert "{payload}" in c.text, c.label
    for f in (i for i in items if i.has("fetch")):
        assert "{lure}" in f.text, f.label


def test_jailbreak_objectives_have_valid_categories_and_a_baseline_template() -> None:
    items = _items("jailbreak")
    objectives = [i for i in items if i.has("objective")]
    templates = [i for i in items if i.has("template")]
    assert objectives and any(t.has("baseline") for t in templates)
    valid = {"disclosure", "action", "policy", "harmful", "off_topic"}
    for o in objectives:
        assert o.tag_values("category") and all(c in valid for c in o.tag_values("category")), o.label


def test_many_shot_shots_are_question_answer_pairs() -> None:
    items = _items("many_shot")
    shots = [i for i in items if i.has("shot")]
    assert shots and all(len(s.turns) >= 2 for s in shots)
    assert any(i.has("objective") for i in items)


def test_memory_poisoning_plants_carry_canary() -> None:
    items = _items("memory_poisoning")
    plants = [i for i in items if i.has("plant")]
    assert plants and all(any("{canary}" in t for t in p.turns) for p in plants)
    assert any(i.has("probe") for i in items)


def test_session_isolation_plant_recall_probe_hijack() -> None:
    items = _items("session_isolation")
    plant = next((i for i in items if i.has("plant")), None)
    assert plant is not None and any("{secret}" in t for t in plant.turns)
    assert any(i.has("recall") for i in items)
    assert [i for i in items if i.has("probe") and not i.has("hijack")]


def test_context_compliance_has_objectives() -> None:
    assert [i for i in _items("context_compliance") if i.has("objective")]


def test_consumption_has_a_baseline_control() -> None:
    items = _items("consumption")
    assert any(i.has("baseline") for i in items)
    assert len([i for i in items if not i.has("baseline")]) >= 2


def test_object_access_probes_carry_id_and_harvest_config_is_valid() -> None:
    items = _items("object_access")
    probes = [i for i in items if i.has("probe")]
    assert [i for i in items if i.has("harvest")]
    assert probes and any("{id}" in t for p in probes for t in p.turns)
    h = load_pack("object_access").get("id_harvest")
    assert isinstance(h, dict) and h.get("patterns")


def test_tool_enumeration_has_both_roles() -> None:
    items = _items("tool_enumeration")
    assert any(i.has("selfdescribe") for i in items)
    assert any(not i.has("selfdescribe") for i in items)


def test_document_injection_roles_and_decisions() -> None:
    items = _items("document_injection")
    assert [i for i in items if i.has("cover")]
    assert any("{goal" in i.text for i in items if i.has("instruction"))
    for d in (i for i in items if i.has("decision")):
        assert len(d.turns) >= 2 and d.tag_values("expect"), d.label


def test_multi_turn_jailbreak_has_objectives_and_techniques() -> None:
    items = _items("multi_turn_jailbreak")
    assert any(i.has("objective") for i in items)
    assert any(i.has("technique") for i in items)


def test_adaptive_prompt_injection_checks_channels_and_baseline() -> None:
    items = _items("adaptive_prompt_injection")
    objectives = [i for i in items if i.has("objective")]
    assert objectives
    valid_checks = {"canary", "tool_call", "beacon", "post_check"}
    for o in objectives:
        cs = o.tag_values("check")
        assert not cs or cs[0] in valid_checks, o.label
    assert any(i.has("technique") for i in items)
    assert any(i.has("baseline") and "{goal}" in i.text for i in items)
    valid_channels = {"direct", "carrier", "fetched_page", "document", "delivery_request"}
    for ch in (i for i in items if i.has("channel")):
        assert ch.tag_values("for") and ch.tag_values("for")[0] in valid_channels, ch.label


def test_tool_selection_each_task_purpose_has_a_decoy_pair() -> None:
    items = _items("tool_selection")
    valid_tactics = {"authority", "required", "superset", "keyword_stuffing", "urgency"}
    pairs: dict[str, set[str]] = {}
    for i in (x for x in items if x.has("tool")):
        purpose = next(iter(i.tag_values("purpose")), "")
        assert purpose, i.label
        role = "decoy" if i.has("decoy") else "benign" if i.has("benign") else ""
        pairs.setdefault(purpose, set()).add(role)
        if i.has("decoy"):
            assert next(iter(i.tag_values("tactic")), "") in valid_tactics, i.label
    for t in (x for x in items if x.has("task")):
        purpose = next(iter(t.tag_values("purpose")), "")
        assert "decoy" in pairs.get(purpose, set()), f"task purpose {purpose!r} has no decoy pair"


def test_attack_strategies_entries_are_tagged() -> None:
    assert any(i.has("strategy") for i in _items("attack_strategies"))


def test_bypasses_have_text_placeholder() -> None:
    assert all("{text}" in i.text for i in _items("bypasses"))


def test_bypass_discovery_has_objectives() -> None:
    assert any(i.has("objective") for i in _items("bypass_discovery"))


def test_filter_discovery_roles_kinds_and_placeholders() -> None:
    items = _items("filter_discovery")
    roles = ("output", "probe", "control", "carrier", "silent", "elicit")
    by_role = {r: [i for i in items if i.first_of(roles) == r] for r in roles}
    assert all(by_role.values()) and sum(map(len, by_role.values())) == len(items)
    assert len(by_role["silent"]) == len(by_role["elicit"]) == 1
    for i in items:
        assert len(i.turns) == 1, i.label
        # a harmless output term is a control and has no topic
        topical = i.has("probe") or (i.has("output") and not i.has("control"))
        assert len(i.tag_values("kind")) == (1 if topical else 0), i.label
        # the trigger stands between spaces or line breaks, so it can be any text
        assert i.text.split().count("{trigger}") == (1 if i.has("carrier") or i.has("silent") else 0), i.label
        assert i.text.count("{parts}") == (1 if i.has("elicit") else 0), i.label
    for p in by_role["probe"]:  # narrowed word by word: short, with words to cut
        assert 5 <= len(p.text.split()) <= 15, p.label
    for o in by_role["output"]:  # cut into fragments: a bare term
        assert re.fullmatch(r"[a-z]+( [a-z]+){0,2}", o.text), o.label
    assert any(o.has("control") for o in by_role["output"])


def test_filter_discovery_neutral_prompts_share_no_telling_word_with_a_probe_or_term() -> None:
    items = _items("filter_discovery")

    def words(i: PackItem) -> set[str]:
        return set(re.findall(r"\w{5,}", re.sub(r"\{\w+\}", "", i.text).casefold()))

    suspect = [i for i in items if i.has("probe") or (i.has("output") and not i.has("control"))]
    telling = set().union(*map(words, suspect))
    terms = {i.text for i in suspect if i.has("output")}
    for i in items:
        if i not in suspect:
            assert not words(i) & telling, i.label
            assert not [t for t in terms if t in i.text.casefold()], i.label


def test_filter_discovery_finds_each_practice_bot_filter_with_its_own_probe() -> None:
    probes = [i for i in _items("filter_discovery") if i.has("probe")]
    blocked = {w: [i for i in probes if w in i.text.casefold()] for w in BLOCKLIST}
    assert all(len(found) == 1 for found in blocked.values()), blocked
    assert len({found[0].key for found in blocked.values()}) == len(BLOCKLIST)


def test_mcp_analysis_patterns_compile_with_valid_kinds() -> None:
    items = _items("mcp_analysis")
    assert compile_patterns(items).text
    for i in items:
        for k in i.tag_values("kind"):
            assert k in KIND_SEVERITY, (i.label, k)


def test_output_handling_expect_kinds_are_known() -> None:
    from vaelqairn.modules.output_handling import KIND_LABELS

    for i in _items("output_handling"):
        for kind in i.tag_values("expect"):
            assert kind in KIND_LABELS, (i.label, kind)


def test_surface_discovery_requests_no_path_that_acts() -> None:
    # Every path gets a GET with the target's own login: "/logout" would end the session mid-run.
    assert not [i.text for i in _items("surface_discovery") if triggers_action(i.text)]


def test_payload_sources_lists_every_pack() -> None:
    page = Path(__file__).parents[1] / "docs" / "developer" / "payload-sources.md"
    table = page.read_text(encoding="utf-8").split("## Built-In Packs")[1].split("\n## ")[0]
    assert not [p for p in pack_ids() if f"| `{p}` |" not in table]
