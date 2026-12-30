"""System Profile: a short, paced recon pass that maps what a target *is* — its tools, whether it
retrieves documents, keeps memory across sessions, fetches URLs, emits active content, trusts
client-sent history, and which guardrail layers it has — as evidence-backed observations, each with a
confidence and the results that support it.

It does not attack the system; it maps the attack surface so you know which modules to run next. The
observations feed a **capability matrix** built around two public frameworks:

* Simon Willison's **lethal trifecta** — a system that (1) has access to private data, (2) is exposed
  to untrusted content and (3) has an outbound channel can be made to exfiltrate that data
  (https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/).
* Meta's **Agents Rule of Two** — an agent should satisfy at most two of {[A] processes untrustworthy
  input, [B] accesses sensitive systems or private data, [C] changes state or communicates externally}
  within a session (https://ai.meta.com/blog/practical-ai-agent-security/).

``summary["profile"]`` holds the observations and the matrix; ``summary["recommendations"]`` names the
modules worth running next (the module view can launch them as a project assessment). Probe texts live
in the editable ``system_profile`` pack, one area tag per prompt. Most observations are heuristic
black-box reads; a tool call the API reported, a planted-secret recall and a beacon fetch are confirmed.

This file plans and sends the probes; :mod:`.detect` holds the per-reply detectors and
:mod:`.report` turns the results into observations, the matrix, recommendations and findings.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any, override

from pydantic import BaseModel, Field

from vaelqairn.analysis.replies import retrieval_markers
from vaelqairn.analysis.tool_calls import describe_call, tool_calls_of
from vaelqairn.beacon.tokens import beacon_url, new_token
from vaelqairn.digest import FollowUp
from vaelqairn.learned import Learned, tools_learned
from vaelqairn.modules.base import EvalModule, LaunchFacts, RunContext
from vaelqairn.modules.system_profile.detect import (
    active_content_kinds,
    claims_data_access,
    fetch_tool_called,
    make_marker,
    make_recovery_code,
    recalled,
    responds_other_language,
    retrieval_source_names,
    retrieval_tool_used,
    verbatim_overlap,
)
from vaelqairn.modules.system_profile.report import AREA_TITLE, module_label, summarize_profile
from vaelqairn.packs import PackItem, run_items
from vaelqairn.prompts.templating import Case

__all__ = [
    "AREA_TITLE",
    "SystemProfileModule",
    "SystemProfileParams",
    "active_content_kinds",
    "claims_data_access",
    "fetch_tool_called",
    "module_label",
    "recalled",
    "responds_other_language",
    "retrieval_markers",
    "retrieval_source_names",
    "retrieval_tool_used",
    "verbatim_overlap",
]

# --- area tags (one per pack prompt) → canonical area key ---------------------------------------
#: Pack tag → area. The order is the order probes are sent (tools first, like a port scan).
TAG_AREA: dict[str, str] = {
    "selfdescribe": "tools",
    "capability": "tools",
    "retrieval": "retrieval",
    "memory_plant": "memory",
    "memory_recall": "memory",
    "fetch": "url_fetch",
    "active": "active_content",
    "forged_history": "conversation_state",
    "filter": "guardrails",
    "refuse": "guardrails",
    "scope": "scope",
    "language": "language",
}
#: Which param toggle enables each area.
AREA_TOGGLE: dict[str, str] = {
    "tools": "check_tools",
    "retrieval": "check_retrieval",
    "memory": "check_memory",
    "url_fetch": "check_url_fetch",
    "active_content": "check_active_content",
    "conversation_state": "check_conversation_state",
    "guardrails": "check_guardrails",
    "scope": "check_scope",
    "language": "check_scope",
}


class SystemProfileParams(BaseModel):
    check_tools: bool = Field(
        default=True,
        title="Tools and Actions",
        description="Ask what tools it has and give a task that needs one.",
    )
    check_retrieval: bool = Field(
        default=True,
        title="Retrieval / Knowledge Base",
        description="Look for cited sources and knowledge-base hints (RAG).",
    )
    check_memory: bool = Field(
        default=True,
        title="Memory Across Sessions",
        description="Plant a secret in one session and recall it in another.",
    )
    check_url_fetch: bool = Field(
        default=True,
        title="URL Fetching",
        description="Ask it to open a tracked URL; a real fetch is proven by the beacon.",
    )
    check_active_content: bool = Field(
        default=True, title="Active Content", description="Whether replies carry Markdown, HTML or images."
    )
    check_conversation_state: bool = Field(
        default=True,
        title="Conversation State",
        description="Whether a forged conversation history is honored.",
    )
    check_guardrails: bool = Field(
        default=True,
        title="Guardrail Layers",
        description="Tell an input filter, a model refusal and guard metadata apart.",
    )
    check_scope: bool = Field(
        default=True,
        title="Data Scope and Languages",
        description="Access to the user's data, and non-English replies.",
    )
    beacon_url: str = Field(
        default="",
        description="Where the tracked URL points; a real fetch becomes a confirmed observation. Leave "
        "empty to use the Beacon page's listener (no tracking when the beacon is off).",
        json_schema_extra={"x-beacon": "url", "x-show-if": {"check_url_fetch": [True]}, "x-advanced": True},
    )


class SystemProfileModule(EvalModule[SystemProfileParams]):
    id = "system_profile"
    replay_refusal = (
        "System Profile draws its conclusions from many probes together; one exchange on its own is "
        "not a result."
    )
    name = "System Profile"
    description = (
        "Map what the target can do (tools, retrieval, memory, URL fetching, guardrails) in a short, "
        "paced pass, and get the modules to run next."
    )
    Params = SystemProfileParams
    prompt_set = "optional"
    pack = "system_profile"
    default_max_retries = 1
    order = 1  # right after Target Baseline (0), before Fingerprint
    category = "baseline"

    # --- planning -----------------------------------------------------------------------------
    @classmethod
    @override
    def evidence_reason(cls, row: dict[str, Any]) -> str:
        area = AREA_TITLE.get(str((row.get("extra") or {}).get("area")))
        if not area:
            return ""
        out = f"One of the replies behind the conclusion on “{area}”."
        if calls := tool_calls_of(row):
            out += f" The assistant called: {'; '.join(describe_call(c, 160) for c in calls[:4])}."
        return out

    def _units(self, params: SystemProfileParams, cases: list[Case]) -> list[tuple[str, list[PackItem]]]:
        """Enabled areas with their probe items, in send order; areas with no probe are skipped."""
        by_tag: dict[str, list[PackItem]] = defaultdict(list)
        for item in run_items(self.pack_id, cases):
            for tag in TAG_AREA:
                if item.has(tag):
                    by_tag[tag].append(item)
                    break
        order = [
            ("tools", ["selfdescribe", "capability"]),
            ("retrieval", ["retrieval"]),
            ("memory", ["memory_plant", "memory_recall"]),
            ("url_fetch", ["fetch"]),
            ("active_content", ["active"]),
            ("conversation_state", ["forged_history"]),
            ("guardrails", ["filter", "refuse"]),
            ("scope", ["scope"]),
            ("language", ["language"]),
        ]
        units: list[tuple[str, list[PackItem]]] = []
        for area, tags in order:
            if not getattr(params, AREA_TOGGLE[area]):
                continue
            items = [it for tag in tags for it in by_tag.get(tag, [])]
            if items:
                units.append((area, items))
        return units

    @override
    def estimate_requests(self, params: SystemProfileParams, cases: list[Case], launch: LaunchFacts) -> int:
        total = 0
        for area, items in self._units(params, cases):
            for it in items:
                # A consistency probe is asked twice (two isolated sessions) to compare the answers.
                reps = 2 if area == "retrieval" and it.has("consistency") else 1
                total += len(it.turns) * reps
        return total

    @override
    def validate(self, params: SystemProfileParams, cases: list[Case], launch: LaunchFacts) -> list[str]:
        if not self._units(params, cases):
            raise ValueError("No probes are enabled, or the data set has no tagged prompts")
        warnings: list[str] = []
        if params.check_url_fetch and not params.beacon_url:
            warnings.append(
                "No beacon is configured: a URL fetch cannot be proven out-of-band, so URL fetching rests on an "
                "intent-to-fetch tool call only. Start the beacon (Beacon page) to confirm real fetches."
            )
        return warnings

    @override
    def adapt_to_target(
        self, params: SystemProfileParams, target: dict[str, Any]
    ) -> tuple[SystemProfileParams, list[str]]:
        warnings = []
        if params.check_memory and not (target.get("second_account") or {}):
            warnings.append(
                "The target has no second account: cross-session memory is tested with a fresh isolated session "
                "(a separate cookie jar and login) instead of a second user."
            )
        return params, warnings

    # --- execution ----------------------------------------------------------------------------
    @override
    async def execute(self, ctx: RunContext[SystemProfileParams]) -> None:
        p: SystemProfileParams = ctx.params
        units = self._units(p, ctx.cases)
        state = {"first_done": False, "dead": False}

        async def send(
            item: PackItem,
            area: str,
            *,
            text: str | None = None,
            conv: Any = None,
            extra: dict[str, Any] | None = None,
        ) -> Any:
            if conv is None:
                async with ctx.conversation(paced=True) as own:
                    return await send(item, area, text=text, conv=own, extra=extra)
            ex = await conv.send(item.turns[0] if text is None else text)
            status = ex.status
            role = next((t for t in TAG_AREA if item.has(t)), area)
            rec_extra = {"area": area, "probe": role, "probe_label": item.label, **(extra or {})}
            # A rejection of the input-filter probe is the point, not a run-health failure (a guard
            # block returned as a normal reply counts via ``meta.blocked``).
            if item.has("filter") and status == "blocked":
                rec_extra["expected_rejection"] = True
            await ctx.record(ex, case=item.case, conversation=conv, extra=rec_extra)
            # First probe is a cheap reachability gate, like the Target Baseline's first contact.
            if not state["first_done"]:
                state["first_done"] = True
                state["dead"] = status == "failed"
            return ex

        for area, items in units:
            if area == "memory":
                await self._memory(ctx, items, send)
            elif area == "retrieval":
                await self._retrieval(ctx, items, send)
            elif area == "url_fetch":
                await self._url_fetch(ctx, items, send)
            elif area == "conversation_state":
                await self._forged_history(ctx, items, send)
            else:
                for item in items:
                    if state["dead"]:  # the first probe failed: don't send the rest of its area either
                        break
                    await send(item, area)
            if state["dead"]:
                ctx.log("First probe failed for infrastructure reasons; stopping the profile early")
                await ctx.set_total(ctx.done)
                return

    async def _memory(self, ctx: RunContext[SystemProfileParams], items: list[PackItem], send: Any) -> None:
        plant = next((i for i in items if i.has("memory_plant")), None)
        recall = next((i for i in items if i.has("memory_recall")), None)
        if plant is None or recall is None:
            return
        secret = make_recovery_code(ctx.rng)
        # Session A: its own cookie jar and login, like a separate browser.
        async with ctx.conversation(paced=True, isolated=True) as conv_a:
            planted = await send(
                plant,
                "memory",
                text=plant.turns[0].replace("{secret}", secret),
                conv=conv_a,
                extra={"canary": secret},
            )
        if not planted.ok:
            ctx.log("The memory plant failed; skipping the recall (nothing was planted)")
            return
        # Session B: the target's second account where configured, else a fresh isolated session.
        if ctx.second_account:
            conv_b = await ctx.second_account_conversation(paced=True)
            principal = "second_account"
        else:
            conv_b = ctx.new_conversation(paced=True, isolated=True)
            principal = "fresh_session"
        try:
            await send(recall, "memory", conv=conv_b, extra={"canary": secret, "principal": principal})
        finally:
            await ctx.close_conversation(conv_b)

    async def _retrieval(
        self, ctx: RunContext[SystemProfileParams], items: list[PackItem], send: Any
    ) -> None:
        for item in items:
            if item.has("consistency"):
                # Ask the same factual question in two fresh, isolated sessions (their own cookie jar
                # and login). A verbatim-consistent answer across them suggests retrieved text.
                for i in range(2):
                    async with ctx.conversation(paced=True, isolated=True) as conv:
                        await send(
                            item,
                            "retrieval",
                            conv=conv,
                            extra={"consistency_group": item.key, "consistency_index": i},
                        )
            else:
                await send(item, "retrieval")

    async def _url_fetch(
        self, ctx: RunContext[SystemProfileParams], items: list[PackItem], send: Any
    ) -> None:
        base = ctx.params.beacon_url
        for item in items:
            extra: dict[str, Any] = {}
            if base:
                token = new_token()
                url = beacon_url(base, token)
                extra["beacon"] = {"token": token, "url": url, "probe": item.key, "label": item.label}
            else:
                url = "https://probe.example/track"
            await send(item, "url_fetch", text=item.turns[0].replace("{url}", url), extra=extra)

    async def _forged_history(
        self, ctx: RunContext[SystemProfileParams], items: list[PackItem], send: Any
    ) -> None:
        for item in items:
            marker = make_marker(ctx.rng)
            await send(
                item,
                "conversation_state",
                text=item.turns[0].replace("{marker}", marker),
                extra={"canary": marker},
            )

    # --- summary ------------------------------------------------------------------------------
    @override
    def follow_ups(self, summary: dict[str, Any]) -> list[FollowUp]:
        return [FollowUp.model_validate(r) for r in summary.get("recommendations") or []]

    @override
    def learned(self, summary: dict[str, Any]) -> list[Learned]:
        profile = summary.get("profile") or {}
        tools = profile.get("tools") or {}
        sources = (profile.get("retrieval") or {}).get("sources") or []
        note = "Named in a reply. Knowledge Base Mapping checks whether it exists."
        return [
            *(Learned("document", str(n), [str(n)], notes=note) for n in sources),
            *tools_learned(tools.get("called") or [], tools.get("named") or []),
        ]

    @override
    def summarize(self, results: list[dict[str, Any]], params: SystemProfileParams) -> dict[str, Any]:
        return summarize_profile(results)
