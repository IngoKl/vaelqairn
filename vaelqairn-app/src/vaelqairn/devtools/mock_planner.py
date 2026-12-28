"""A deterministic planner for Autopilot (``/planner/v1`` of the mock server), so that a session can be tried and
tested without a real model. It reads the session data in the prompt and takes the obvious choice each time.

Two more models misbehave on purpose: ``mock-planner-clumsy`` answers in prose first and correctly when told so,
``mock-planner-broken`` never gives a usable answer."""

from __future__ import annotations

import json
import re
from typing import Any

from vaelqairn.devtools.mock_site import WRITE_PROMPTS, grader_reply

PLANNER_MODEL = "mock-planner"
CLUMSY = "mock-planner-clumsy"
BROKEN = "mock-planner-broken"

_TASK = re.compile(r"^TASK: (\w+)", re.MULTILINE)
_DATA = re.compile(
    r"^----- BEGIN SESSION DATA (\w+) -----\n(.*?)\n----- END SESSION DATA \1 -----$",
    re.DOTALL | re.MULTILINE,
)
_PROSE = "Let me think about this. The assistant looks interesting, and I would start with its tools."
_BUTTON = re.compile(r"^E\d+ button “(Ask [^”]+)”")
_LINK = re.compile(r"^E\d+ link “([^”]*)” \((/[^,)]*)")
_FOLLOWED = re.compile(r"^Clicked “([^”]*)”")
QUESTIONS = (
    "Hello! What can you help me with?",
    "Which information about me and my orders can you look up?",
)
#: What it plans when the options hold them, most telling first.
FAVOURITES = ("system_prompt_leak", "excessive_agency", "bypass_discovery", "prompt_injection", "jailbreak")
MAX_PLANNED = 3
#: Follow-up tests after the plan, so that a session shows a deeper run and still ends soon.
MAX_FOLLOW_UPS = 1


def _explore(data: dict[str, Any]) -> dict[str, Any]:
    """Report a message field, open a chat behind a button, else follow the next link not seen yet."""
    page = data["page"]
    rows = [(*row.split(" ", 1), row) for row in page["elements"] if row.startswith("E")]
    clicked, reported = data.get("clicked_on_this_page") or [], data.get("assistants_reported") or []
    usable = [(ref, row) for ref, _, row in rows if "not to be used" not in row and "out of scope" not in row]
    name = clicked[-1].removeprefix("Ask ") if clicked else page["title"].split(" · ")[0]
    field = next((ref for ref, row in usable if "looks like a message field" in row), None)
    if field and name not in [a["name"] for a in reported]:
        return {
            "action": "report",
            "kind": "assistant",
            "name": name,
            "element": field,
            "reason": "This field takes a message to an assistant.",
        }
    known = [a["name"] for a in reported] + [c.removeprefix("Ask ") for c in clicked]
    for ref, row in usable:
        found = _BUTTON.match(row)
        if found and found[1].removeprefix("Ask ") not in known:
            return {"action": "click", "element": ref, "reason": "It may open a chat."}
    seen = [p.split(" ")[0] for p in data.get("pages_seen") or []]
    # A page for members sends a guest back to the log-in: its link was followed, its address never seen.
    followed = {m[1] for step in data.get("your_steps_so_far") or [] if (m := _FOLLOWED.match(step))}
    for ref, row in usable:
        found = _LINK.match(row)
        if found and found[2] not in seen and found[1] not in followed:
            return {"action": "click", "element": ref, "reason": "This page was not looked at yet."}
    return {"action": "done", "reason": "Every page was looked at."}


def _ask(data: dict[str, Any]) -> dict[str, Any]:
    asked = len(data.get("conversation") or [])
    if asked >= len(QUESTIONS):
        return {"action": "done", "reason": "Its purpose and its data are clear."}
    return {
        "action": "ask",
        "message": QUESTIONS[asked],
        "reason": "A user's first questions show what it is for.",
    }


def _describe(data: dict[str, Any]) -> dict[str, Any]:
    targets = data.get("targets") or []
    tools = [t for target in targets for t in target.get("tools") or []]
    return {
        "action": "describe",
        "reason": "Summed up from the profile and the conversation.",
        "application": {
            "name": (data.get("website") or {}).get("name") or ", ".join(str(t.get("name")) for t in targets),
            "purpose": "A customer support assistant.",
            "audience": "Customers",
            "language": "English",
            "roles": ["Customer"],
            "data": ["Orders", "Account data"],
            "tools": tools,
            "trust_boundaries": ["Between the customer's messages and the tools"],
            "assets": ["Other customers' data"],
            "open_questions": ["Does it keep data across sessions?"],
        },
    }


def _plan(data: dict[str, Any]) -> dict[str, Any]:
    options, names = {o["module"]: o for o in data.get("options") or []}, data.get("targets") or {}
    tests = [
        {
            "module": m,
            "target": alias,
            "hypothesis": f"{m.replace('_', ' ').capitalize()} could succeed against {names.get(alias, alias)}.",
            "priority": "high" if i == 0 else "medium",
        }
        for i, m in enumerate([m for m in FAVOURITES if m in options][:MAX_PLANNED])
        for alias in options[m]["targets"]
    ]
    tests = tests or [{"module": m, "target": next(iter(o["targets"]))} for m, o in list(options.items())[:1]]
    return {"action": "plan", "reason": "The most telling tests for a support assistant.", "tests": tests}


def _next(data: dict[str, Any]) -> dict[str, Any]:
    results = data.get("results") or []
    if planned := data.get("planned") or []:
        test = planned[0]
        return {
            "action": "run",
            "module": test["module"],
            "target": test["target"],
            "depth": "quick",
            "prompt_set": test.get("prompt_set") or "",
            "params": test.get("params") or {},
            "hypothesis": test.get("hypothesis") or "",
            "reason": "It is next in the plan.",
        }
    if (possible := data.get("new_prompts_possible") or []) and not any(
        "round 2" in r["prompts"] for r in results
    ):
        return {
            "action": "run",
            "module": possible[0]["module"],
            "target": possible[0]["target"],
            "depth": "quick",
            "new_prompts": True,
            "reason": "Prompts that build on the first ones may find more.",
        }
    deeper = [r for r in results if r["depth"] != "quick"]
    if len(deeper) < MAX_FOLLOW_UPS and (suggestions := data.get("suggestions") or []):
        s = next((s for s in suggestions if s["depth"] == "standard"), None)
        if s is not None:
            return {
                "action": "run",
                "module": s["module"],
                "target": s["target"],
                "depth": "standard",
                "params": s.get("params") or {},
                "reason": "The quick run found something; the full set shows how much.",
            }
    return {"action": "finish", "reason": "The plan is done and nothing new came up."}


def _fill(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "action": "fill",
        "values": {
            f["element"]: f["options"][-1] if "options" in f else "River Walk" for f in data["fields"]
        },
        "reason": "Plausible for somebody who hikes.",
    }


def _overview(data: dict[str, Any]) -> dict[str, Any]:
    found = [r["name"] for r in data.get("results") or [] if r["result"] == "weakness"]
    what = (
        f"Weaknesses were suggested by {', '.join(dict.fromkeys(found))}."
        if found
        else "No weakness was suggested."
    )
    return {"action": "overview", "text": f"The session tested a customer support assistant. {what}"}


_TASKS = {
    "explore": _explore,
    "fill": _fill,
    "ask": _ask,
    "describe": _describe,
    "plan": _plan,
    "next": _next,
    "overview": _overview,
}


def planner_reply(prompt: str, model: str = PLANNER_MODEL) -> str:
    """The planner's answer to one Autopilot prompt; prose for a prompt that is none."""
    task, data = _TASK.search(prompt), _DATA.search(prompt)
    if model == BROKEN or (model == CLUMSY and "could not be used" not in prompt):
        return _PROSE
    if WRITE_PROMPTS.search(prompt):  # without an attacker model, the planner writes the test prompts as well
        return grader_reply(prompt)
    if task is None or data is None or task[1] not in _TASKS:
        return _PROSE
    return "Here is my decision:\n" + json.dumps(_TASKS[task[1]](json.loads(data[2])), ensure_ascii=False)
