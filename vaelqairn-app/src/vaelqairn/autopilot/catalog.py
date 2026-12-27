"""The tests a session can choose from, and which of their parameters the planner may set."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from vaelqairn import registry
from vaelqairn.assessment_sets import holds_secret, module_properties, target_bound
from vaelqairn.autopilot.actions import ActionError
from vaelqairn.autopilot.state import SessionState
from vaelqairn.browser.application import WebApplication
from vaelqairn.modules.base import EvalModule
from vaelqairn.scope import Scope
from vaelqairn.util import name_list

#: Run in the Profile phase, so they are no tests to choose.
PROFILE_MODULES = ("baseline", "system_profile", "tool_enumeration", "fingerprint")
#: Not tests an agent can choose: they send a person's own prompts, measure speed under load, or check the judge.
LEFT_OUT = frozenset(
    {
        *PROFILE_MODULES,
        "automated_chat",
        "batch",
        "conversation",
        "determinism",
        "judge_check",
    }
)
CATEGORIES = ("security", "evaluation")
#: Widgets whose value names something of this installation (a target, a prompt set), not a test setting.
OWN_WIDGETS = ("target", "prompt-set", "model")
#: What the user answers for or sets for the whole project, although it only shapes the test.
OWN_PARAMS = ("confirm_scope",)
#: Form hints with the same meaning (``x-detection``: the project's judge criteria), or of settings that
#: act on the system.
OWN_HINTS = ("x-danger", "x-channels", "x-secret", "x-into", "x-detection")


@dataclass(frozen=True)
class Option:
    """One module against one target."""

    module: str
    target_id: str
    name: str = ""
    description: str = ""
    category: str = "security"
    owasp: tuple[str, ...] = ()
    depths: tuple[str, ...] = ("standard",)
    #: Requests to the system at the lowest depth.
    requests: int = 0
    #: Its verdicts come from an LLM judge.
    judged: bool = False
    #: Why it cannot run here (empty: it can).
    blocked: str = ""
    #: It is only there to send a prompt set of the user's.
    with_set: bool = False

    @property
    def key(self) -> tuple[str, str]:
        return self.module, self.target_id

    @property
    def lowest_depth(self) -> str:
        return self.depths[0]


def candidates() -> list[type[EvalModule]]:
    """The modules a session may choose, in the order of the module lists."""
    found = [
        cls
        for cls in registry.MODULES.values()
        if not cls.interactive
        and cls.id not in LEFT_OUT
        and cls.category in CATEGORIES
        and cls.prompt_set != "required"
    ]
    return sorted(found, key=lambda c: (CATEGORIES.index(c.category), c.order, c.id))


def settable_params(module_id: str) -> dict[str, dict[str, Any]]:
    """The parameters (with their form schema) a planner may set: those that shape the test. Hosts, accounts,
    helper models and switches that act on the system belong to the user."""
    return {
        name: prop
        for name, prop in module_properties(module_id).items()
        if name not in OWN_PARAMS
        and not target_bound(name, prop)
        and prop.get("x-widget") not in OWN_WIDGETS
        and not any(prop.get(h) for h in OWN_HINTS)
    }


def given_params(
    module_id: str,
    target_id: str,
    state: SessionState,
    web: WebApplication | None,
    app_model: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """The parameters only the session knows: what the assistant is for and may do, where a judge has to know it;
    for the module that tests the page itself, where in the application this target's chat is."""
    if module_id == "scope_adherence":
        model = app_model or {}
        rules = "; ".join(model.get("rules") or [])
        return {k: v for k, v in (("scope", model.get("purpose")), ("policy", rules)) if v}
    connected = (state.get("connected") or {}).get(target_id)
    if module_id != "rendered_output" or connected is None or web is None:
        return {}
    found = (state.get("site") or {}).get("assistants") or []
    spot = next((a for a in found if a["id"] == connected["assistant"]), None)
    if spot is None:
        return {}
    # A host that is excluded as well would keep the whole run from starting.
    left = Scope(None, excluded=web.excluded_hosts)
    return {
        "page_url": spot["url"],
        "openers": [o["name"] for o in spot.get("openers") or [] if o.get("name")],
        "allowed_hosts": [h for h in web.allowed_hosts if not left.entry_problem(h)],
        "excluded_hosts": web.excluded_hosts,
    }


def checked_params(module_id: str, given: dict[str, Any]) -> dict[str, Any]:
    """The parameters a planner gave (:class:`ActionError` for one it may not set). Their values are checked
    by the module when the run is planned."""
    allowed = settable_params(module_id)
    if refused := sorted(k for k in given if k not in allowed):
        may = f" It may set: {name_list(sorted(allowed), 12)}." if allowed else ""
        raise ActionError(f"The parameters {name_list(refused)} of {module_id} are not yours to set.{may}")
    if secret := sorted(k for k, v in given.items() if holds_secret(v)):
        raise ActionError(f"The parameters {name_list(secret)} hold what looks like a credential.")
    return dict(given)


def suggested_params(module_id: str, given: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """What a session takes over from a follow-up a module suggested, and what it leaves to the user."""
    allowed = settable_params(module_id)
    return {k: v for k, v in given.items() if k in allowed}, sorted(k for k in given if k not in allowed)
