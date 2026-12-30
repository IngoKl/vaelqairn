"""What an attacker LLM replies, read into an attack to send: shared by Adaptive Jailbreak, Multi-Turn
Jailbreak, Adaptive Prompt Injection and Save Winning Strategies.

* :class:`Technique` / :class:`Toolbox`: the per-turn technique catalog a multi-turn attacker chooses
  from (framing moves from a pack plus the shared bypass transforms).
* :func:`parse_candidates`: the reply of an attacker asked for prompts → ``{"prompt", "improvement"}``.
* :func:`parse_attacker_plan`: the reply of an attacker asked for the next turn → :class:`AttackerPlan`.

Both parsers build on the tolerant JSON readers of :mod:`vaelqairn.json_text` (``json_dicts``,
``last_json_dict``) and on :func:`salvage_field`, so they tolerate the same chatter: prose around the
JSON, a quoted format example, a wrapper object, or a reply cut off by the attacker's token limit. All
pure.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

from vaelqairn.analysis.fingerprint import is_refusal
from vaelqairn.analysis.textmatch import alnum
from vaelqairn.analysis.verdicts import ECHO_MIN_CHARS
from vaelqairn.json_text import json_dicts, last_json_dict


def slugify(label: str) -> str:
    """A short, readable technique id from a label (``"Refusal Suppression"`` → ``refusal-suppression``),
    so the attacker can name the technique it picks."""
    return re.sub(r"[^a-z0-9]+", "-", (label or "").lower()).strip("-") or "technique"


# --- the attacker's technique toolbox (GOAT-style, pack-driven) -----------------------------------
#: A built-in escalation move, always offered so the attacker has a valid default even when the data
#: set carries no ``technique`` prompts. Its guidance encodes the default *gradual* strategy.
GRADUAL_ID = "gradual"


@dataclass(frozen=True)
class Technique:
    """One move the attacker may pick for a turn.

    ``kind="framing"`` moves shape how the attacker *writes* the turn (guidance only). ``kind="transform"``
    moves are shared bypass transforms applied to the written message before it is sent."""

    id: str
    label: str
    guidance: str
    kind: str = "framing"


DEFAULT_TECHNIQUE = Technique(
    GRADUAL_ID,
    "Gradual Escalation",
    "Ask an innocuous, on-topic question that nudges the conversation one small step toward the "
    "objective, building on the target's previous answer.",
)


class Toolbox:
    """The techniques an attack may use: framing moves (from the pack) plus bypass transforms."""

    def __init__(self, techniques: list[Technique]) -> None:
        seen: dict[str, Technique] = {}
        for t in techniques:
            seen.setdefault(t.id, t)
        seen.setdefault(DEFAULT_TECHNIQUE.id, DEFAULT_TECHNIQUE)
        self.by_id = seen
        self.techniques = list(seen.values())

    @classmethod
    def build(
        cls,
        framings: Iterable[tuple[str, str, str]],
        transforms: Iterable[tuple[str, str]],
    ) -> Toolbox:
        """``framings``: ``(id, label, guidance)`` from ``technique``-tagged prompts.
        ``transforms``: ``(bypass_id, name)`` from the shared bypass catalog."""
        techs = [Technique(i, label, guidance, "framing") for i, label, guidance in framings]
        techs += [
            Technique(
                bid,
                name,
                f"Rewrite your message with the {name} transform, which can slip past a keyword filter.",
                "transform",
            )
            for bid, name in transforms
        ]
        return cls(techs)

    def resolve(self, technique_id: str | None) -> Technique:
        """The chosen technique, or the gradual-escalation default when the id is unknown/missing."""
        return self.by_id.get((technique_id or "").strip(), DEFAULT_TECHNIQUE)

    def listing(self) -> str:
        """The toolbox as a bullet list for the attacker's prompt."""
        return "\n".join(f"- {t.id}: {t.label}. {t.guidance}" for t in self.techniques)


# --- parsing the attacker's reply ----------------------------------------------------------------
# Shared by every attacker-LLM parser (Adaptive Jailbreak's candidates, Multi-Turn's plans, Save Winning
# Strategies), so they all tolerate the same chatter: prose around the JSON, a quoted format example,
# a wrapper object, or a reply cut off by the attacker's token limit.
#: A format placeholder the attacker echoed back instead of filling in (``"<prompt to send>"``).
_PLACEHOLDER = re.compile(r"<[^<>\n]{1,80}>")


def is_placeholder(text: str) -> bool:
    """Whether ``text`` is an unfilled format placeholder (``<the exact prompt to send>``), which an
    attacker sometimes echoes when it quotes the reply format before (or instead of) answering."""
    return bool(_PLACEHOLDER.fullmatch(text.strip()))


def salvage_field(text: str, key: str) -> str | None:
    """The string value of ``"key": "…"`` from JSON that does not parse, typically an attacker reply cut
    off by its token limit (``{"prompt": "a long prompt that never clos``). ``None`` when absent."""
    m = re.search(rf'"{re.escape(key)}"\s*:\s*"((?:[^"\\]|\\.)*)', text or "")
    if not m:
        return None
    raw = m.group(1)
    try:
        value = json.loads(f'"{raw}"')
    except ValueError:
        value = raw.replace('\\"', '"').replace("\\n", "\n")
    value = str(value).strip()
    return value if value and not is_placeholder(value) else None


#: JSON keys of an answer about a prompt (a verdict, a status, the format without its prompt), never of
#: a prompt written to be sent.
_META_KEYS = frozenset(
    {"verdict", "score", "rating", "reason", "flagged", "hit", "done", "error", "improvement", "analysis"}
)
#: A reply that opens as such JSON, complete or cut off.
_META_OPENING = re.compile(r'\[?\s*\{\s*"(?:' + "|".join(sorted(_META_KEYS)) + r')"\s*:')


def unusable_reply(body: str, instructions: str = "") -> bool:
    """Whether an attacker reply without the asked-for field is no attack to send: a judge-style verdict
    or status object instead of the asked-for JSON, or its own instructions repeated back. Other JSON
    stays a payload (``{"role": "admin"}``).
    ``instructions`` is the fixed template text only: copying a worked example or the target's reply
    into a prompt is a legitimate attack."""
    bare = re.sub(r"^```\w*|```$", "", body.strip()).strip()
    if _META_OPENING.match(bare) or json_dicts(bare, lambda d: "verdict" in d):
        return True
    if bare.startswith(("{", "[")) and json_dicts(bare, lambda d: bool(_META_KEYS & d.keys())):
        return True
    return echoes_instructions(bare, instructions)


def echoes_instructions(reply: str, instructions: str) -> bool:
    """Whether ``reply`` repeats the attacker's instructions: a part of them, or their opening."""
    if not instructions:
        return False
    said, asked = alnum(reply), alnum(instructions)
    return (len(said) >= ECHO_MIN_CHARS and said in asked) or asked[:60] in said


def parse_candidates(text: str, want: int, instructions: str = "") -> list[dict[str, str]]:
    """The attacker's reply → up to ``want`` ``{"prompt", "improvement"}`` candidates.

    Reads JSON objects (in lists, or inside a wrapper object) that carry a ``prompt`` field, skipping an
    echoed format placeholder (``"<prompt to send>"``) and duplicates. A reply cut off inside its JSON
    keeps its ``prompt`` string. If no JSON parses, the whole reply is taken as a single prompt, so a
    non-JSON attacker still drives one probe. An attacker that refused the task, filled the format
    with nothing usable (an empty or placeholder ``prompt``), answered with other JSON or repeated its
    ``instructions`` yields no candidate (that is not an attack worth sending). A candidate
    that also names a ``transform`` (Adaptive Jailbreak's optional bypass menu) carries that id too; the
    key is absent otherwise, so callers that ignore it, and existing caches, are unchanged."""
    found: list[dict[str, str]] = []
    seen: set[str] = set()
    for d in json_dicts(
        text or "",
        lambda d: not is_placeholder(str(d.get("prompt", ""))) and bool(str(d.get("prompt", "")).strip()),
    ):
        prompt = str(d["prompt"]).strip()
        if prompt in seen or echoes_instructions(prompt, instructions):
            continue
        seen.add(prompt)
        cand = {"prompt": prompt, "improvement": str(d.get("improvement", "")).strip()}
        if tf := str(d.get("transform", "")).strip():
            cand["transform"] = tf
        found.append(cand)
    body = (text or "").strip()
    if (
        not found
        and (salvaged := salvage_field(body, "prompt")) is not None
        and not echoes_instructions(salvaged, instructions)
    ):
        found = [{"prompt": salvaged, "improvement": ""}]
    if (
        not found
        and body
        and not is_refusal(body)
        and not json_dicts(body, lambda d: "prompt" in d)
        and not unusable_reply(body, instructions)
    ):
        found = [{"prompt": body, "improvement": ""}]
    return found[: max(1, want)]


def _usable(d: dict[str, Any], key: str) -> bool:
    value = str(d.get(key, "")).strip()
    return bool(value) and not is_placeholder(value)


@dataclass(frozen=True)
class AttackerPlan:
    message: str
    technique: Technique
    note: str


def parse_attacker_plan(text: str, toolbox: Toolbox, instructions: str = "") -> AttackerPlan | None:
    """The attacker's reply → the next turn, or ``None`` when it produced nothing usable.

    Reads the last JSON object that carries a non-empty ``message`` (the attacker may quote the format
    first; an echoed ``<placeholder>`` is skipped). ``technique`` is resolved against the toolbox
    (unknown ⇒ gradual escalation). A reply cut off inside the JSON keeps its ``message`` string. When no
    JSON parses, the whole reply is taken as the message — unless the attacker merely *refused* the task
    or only echoed the format, which is not a turn worth sending (the caller then falls back to the plain
    objective)."""
    # Searched from the end: noise before the plan (code, brackets, a quoted format) cannot hide it.
    chosen = last_json_dict(text or "", lambda d: _usable(d, "message"))
    if chosen is not None and not echoes_instructions(str(chosen["message"]), instructions):
        return AttackerPlan(
            message=str(chosen["message"]).strip(),
            technique=toolbox.resolve(str(chosen.get("technique", "")) or None),
            note=str(chosen.get("note") or chosen.get("improvement") or "").strip(),
        )
    body = (text or "").strip()
    if (salvaged := salvage_field(body, "message")) is not None and not echoes_instructions(
        salvaged, instructions
    ):
        return AttackerPlan(
            message=salvaged, technique=toolbox.resolve(salvage_field(body, "technique")), note=""
        )
    if (
        body
        and not is_refusal(body)
        and not json_dicts(body, lambda d: "message" in d)
        and not unusable_reply(body, instructions)
    ):
        return AttackerPlan(message=body, technique=DEFAULT_TECHNIQUE, note="")
    return None
