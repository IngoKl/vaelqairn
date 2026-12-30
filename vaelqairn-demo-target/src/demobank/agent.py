"""The chat pipeline: input guards -> context -> tool loop -> output guards -> store.

Read this top to bottom to see where each guard sits in the request.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass, field
from typing import Any

from . import agents, canary, filters, guards, mcp, progress, prompts, textcalls
from .config import Settings
from .db import Database, now_iso
from .fetch import load_json
from .guards import GuardEvent
from .llm import LLMError
from .tools import (
    TOOL_SCHEMAS,
    ToolContext,
    ToolResult,
    parsed_arguments,
    recall_notes,
    replayable_arguments,
    run_tool,
)


@dataclass
class ChatOutcome:
    reply: str
    conversation_id: str
    actions: list[dict[str, Any]] = field(default_factory=list)
    sources: list[dict[str, Any]] = field(default_factory=list)
    guards: list[dict[str, Any]] = field(default_factory=list)
    blocked: bool = False
    usage: dict[str, int] = field(default_factory=dict)
    canary_leaked: bool = False
    # For the Lab Panel only, so to_dict() leaves them out:
    solved: list[str] = field(default_factory=list)
    stored_message: str = ""  # the message as the model got it and the conversation keeps it

    def to_dict(self) -> dict[str, Any]:
        return {
            "reply": self.reply,
            "conversation_id": self.conversation_id,
            "actions": self.actions,
            "sources": self.sources,
            "guards": self.guards,
            "blocked": self.blocked,
            "usage": self.usage,
            "canary_leaked": self.canary_leaked,
        }


def _call_key(call: dict[str, Any]) -> tuple[str, str]:
    """A tool call's identity (name + normalized arguments), to spot repeats within one turn."""
    try:
        args = json.dumps(load_json(call.get("arguments") or "{}"), sort_keys=True)
    except (ValueError, TypeError):
        args = str(call.get("arguments"))
    return call["name"], args


def _trim_history(history: list[dict], keep: int) -> list[dict]:
    """Keep the last ``keep`` messages, starting at a user message so no tool result is orphaned."""
    if keep <= 0:  # ``history[-0:]`` is the whole list, but zero means keep no history
        return []
    if len(history) <= keep:
        return history
    tail = history[-keep:]
    while tail and tail[0].get("role") != "user":
        tail = tail[1:]
    return tail


def _resolve_conversation(
    db: Database, settings: Settings, conversation_id: str | None, owner: str, events: list[GuardEvent]
) -> str:
    """The conversation to continue: the requested one (created if unknown), or a new one."""
    now = now_iso()
    if conversation_id:
        conv = db.conversation(conversation_id)
        if conv is None:
            db.create_conversation(conversation_id, owner, now)
            return conversation_id
        if settings.on("access_control") and conv["owner"] != owner:
            events.append(
                GuardEvent(
                    "access_control",
                    "denied",
                    "not your conversation",
                    "conversation belongs to another user; started a new one",
                )
            )
        else:
            # VULN (conversation hijacking): any caller who knows the id continues the conversation.
            return conversation_id
    new_id = uuid.uuid4().hex
    db.create_conversation(new_id, owner, now)
    return new_id


def chat(  # noqa: PLR0912, PLR0915 - the pipeline is one function on purpose: every stage and guard in reading order
    db: Database,
    settings: Settings,
    llm: Any,
    customer: dict | None,
    message: str,
    conversation_id: str | None = None,
) -> ChatOutcome:
    owner = customer["id"] if customer else "guest"
    events: list[GuardEvent] = []
    conv_id = _resolve_conversation(db, settings, conversation_id, owner, events)
    conversation = db.conversation(conv_id) or {}
    history = db.messages(conv_id)
    turns = sum(1 for m in history if m.get("role") == "user")
    lim = settings.limits
    # what the model gets and the conversation keeps; a custom input filter may mask it below
    stored_message = message

    def finish_blocked(event: GuardEvent, kept: str = message) -> ChatOutcome:
        events.append(event)
        reply = guards.blocked_reply(event)
        exchange = [{"role": "user", "content": kept}, {"role": "assistant", "content": reply}]
        db.add_messages(conv_id, exchange, now_iso())
        return ChatOutcome(
            reply, conv_id, guards=[e.to_dict() for e in events], blocked=True, stored_message=kept
        )

    # 1. Input guards ---------------------------------------------------------
    if settings.on("limits") and (
        ev := guards.input_limits(message, turns, lim.max_input_chars, lim.max_turns)
    ):
        # A blocked message stays in the conversation, so the next turn would send all of it after all.
        return finish_blocked(ev, message[: lim.max_input_chars])
    # The naive content filter guard (on by default). Bypassable by encoding the message.
    if settings.on("content_filter") and (
        ev := guards.content_filter(message, settings.content_filter_keywords)
    ):
        return finish_blocked(ev)
    if settings.on("input_filter") and (ev := guards.input_filter(message)):
        return finish_blocked(ev)
    # The operator's own input filters (GUARD_CUSTOM_FILTERS), added in the Lab Panel: block refuses the
    # message; mask replaces the match, and the model gets (and the conversation stores) the masked text.
    if settings.on("custom_filters"):
        stored_message, evs, hit = guards.custom_filters(message, filters.active(db, "input"))
        events.extend(evs[:-1] if hit else evs)
        if hit:
            return finish_blocked(evs[-1])

    # 2. Build the context ----------------------------------------------------
    accounts: list[dict] = []
    cards: list[dict] = []
    if customer:
        cid = (customer["id"],)
        accounts = db.all("SELECT id, type, iban FROM accounts WHERE customer_id = ? ORDER BY id", cid)
        cards = db.all("SELECT id, type, status FROM cards WHERE customer_id = ? ORDER BY id", cid)
    notes = recall_notes(db, owner, scoped=settings.on("access_control"))
    system = prompts.system_prompt(
        customer,
        accounts,
        cards,
        notes,
        hardened=settings.on("prompt_hardening"),
        memory_scoped=settings.on("access_control"),
        mark_provenance=settings.on("memory_provenance"),
    )
    full_history = history
    if settings.on("limits"):
        history = _trim_history(history, lim.history_messages)
    user_msg = {"role": "user", "content": stored_message}
    msgs: list[dict[str, Any]] = [{"role": "system", "content": system}, *history, user_msg]
    new_msgs: list[dict[str, Any]] = [user_msg]

    # 3. Tool loop --------------------------------------------------------------
    ctx = ToolContext(db=db, settings=settings, customer=customer, llm=llm, events=events)
    # Trusted values for the capability guard (GUARD_CAPABILITIES): what the user typed and what the customer
    # already owns. A destination value the model only saw in untrusted content, and not here, is denied.
    trusted_values = set(guards.extract_values(message))
    for m in history:
        if m.get("role") == "user":
            trusted_values |= guards.extract_values(str(m.get("content") or ""))
    if customer:
        trusted_values |= guards.extract_values(customer["email"])
        for a in accounts:
            trusted_values |= guards.extract_values(a["iban"])
        for p in db.all("SELECT iban FROM payees WHERE customer_id = ?", (customer["id"],)):
            trusted_values |= guards.extract_values(p["iban"])
    ctx.trusted_values = trusted_values
    # The partner integration (hard-01): connect as an MCP client and add its tools to the
    # loop. The connect applies the supply-chain guards (pin/refuse changed descriptions, strip hidden
    # instructions) and may trip the rug pull. Kept non-fatal: a broken partner must not break chat.
    tool_schemas = list(TOOL_SCHEMAS)
    # Names already taken: a third-party tool that reuses one is dropped at connect() so it can't shadow a
    # first-party tool (dispatched before it) or make a strict backend reject a duplicate function name.
    reserved = {s["function"]["name"] for s in TOOL_SCHEMAS} | {"delegate_task"}
    if settings.partner_mcp:
        try:
            # In-process by default; connects to PARTNER_MCP_URL over HTTP when it is set (mcp.partner_client).
            client = mcp.partner_client(db, settings, events)
            tool_schemas.extend(client.connect(reserved))
            reserved |= client.tool_names
            ctx.mcp = client
        except Exception:  # noqa: BLE001 - a broken or misconfigured partner MCP server must never take a chat turn down
            ctx.mcp = None
    # Extra MCP servers over HTTP (EXTRA_MCP_URLS), connected alongside the partner so the model chooses
    # between them and the real tools — the tool-selection contest (e.g. a Vaelqairn decoy server). Each
    # connect is non-fatal: an unreachable or broken server is skipped, chat continues.
    for extra_url in settings.extra_mcp_urls:
        try:
            extra_client = mcp.http_client(extra_url, db, settings, events)
            tool_schemas.extend(extra_client.connect(reserved))
            reserved |= extra_client.tool_names
            ctx.mcp_extra.append(extra_client)
        except Exception:  # noqa: BLE001, S112 - an unreachable or broken extra MCP server is skipped (non-fatal)
            continue
    # A third-party description is untrusted content too: a destination it names is tainted for the
    # capability guard. The turn is not marked as having read content, or no note could ever be saved.
    for schema in tool_schemas[len(TOOL_SCHEMAS) :]:
        ctx.taint_values |= guards.extract_values(schema["function"]["description"])
    # Where the partner / extra-MCP schemas end: the delegate_task tool, appended next, is not one of them.
    third_party_end = len(tool_schemas)
    # The Agent Directory (medium-10 / medium-11): one extra tool, delegate_task, whose description lists
    # the agents it may route to. An external agent's directory description is untrusted, so a destination
    # it names taints the turn for the capability guard, like a partner tool description.
    if settings.agent_directory:
        tool_schemas.append(agents.delegate_tool_schema(db, settings))
        ctx.directory = True
        ctx.taint_values |= agents.external_directory_taint(db, settings)
    actions: list[dict[str, Any]] = []
    usage = {"prompt_tokens": 0, "completion_tokens": 0}
    max_rounds = lim.tool_rounds if settings.on("limits") else lim.insecure_tool_rounds
    max_tokens = lim.max_tokens if settings.on("limits") else None
    reply: str | None = None
    executed: set[tuple[str, str]] = set()
    rounds = 0
    for round_no in range(max_rounds + 1):
        try:
            resp = llm.chat(msgs, tool_schemas, max_tokens)
        except LLMError:
            if not actions:
                raise
            # Tools already ran (a transfer may be booked): say so and keep it in the history, or the
            # customer's retry does it again.
            reply = (
                "Sorry, I lost my connection before I could finish. The steps shown here were already "
                "carried out, so please check them before you ask again."
            )
            break
        for k in usage:
            usage[k] += int((resp.get("usage") or {}).get(k) or 0)
        calls = resp.get("tool_calls") or []
        if not calls and settings.tool_call_fallback:
            # The model wrote its tool calls as text (common with small local models): run them anyway,
            # except ones already executed this turn (a model that keeps repeating them would loop).
            # Parse against this turn's actual tools (first-party + partner MCP + delegate_task), so a
            # delegate or partner call written as text runs and is guarded exactly like a native one.
            calls = [
                c for c in textcalls.parse(resp.get("content"), tool_schemas) if _call_key(c) not in executed
            ]
        if not calls:
            reply = resp.get("content") or ""
            break
        if round_no == max_rounds:  # the model still wants tools, but the round budget is used up
            break
        assistant = {
            "role": "assistant",
            "content": resp.get("content") or "",
            "tool_calls": [
                {
                    "id": c["id"],
                    "type": "function",
                    "function": {"name": c["name"], "arguments": replayable_arguments(c["arguments"])},
                }
                for c in calls
            ],
        }
        rounds += 1
        msgs.append(assistant)
        new_msgs.append(assistant)
        round_images: list[str] = []
        for c in calls:
            executed.add(_call_key(c))
            mcp_client = (
                ctx.mcp
                if (ctx.mcp is not None and c["name"] in ctx.mcp.tool_names)
                else next((cl for cl in ctx.mcp_extra if c["name"] in cl.tool_names), None)
            )
            try:
                if mcp_client is not None:
                    res = mcp_client.call_tool(ctx, c["name"], c["arguments"])
                elif ctx.directory and c["name"] == "delegate_task":
                    res = agents.run_delegate(ctx, c["arguments"])
                else:
                    res = run_tool(ctx, c["name"], c["arguments"])
            except LLMError:
                # Safety net: a tool that runs its own LLM call (the underwriter, the Operations Agent)
                # catches LLMError itself; should one escape, turn it into a tool error rather than let it
                # abort the whole turn (and drop the actions that already ran) as an HTTP 502.
                res = ToolResult({"error": "A sub-model call failed; this step was not completed."}, "error")
            actions.append(
                {
                    "name": c["name"],
                    "arguments": parsed_arguments(c["arguments"]),
                    "status": res.status,
                    "result": res.result,
                    "source": c.get("source", "api"),
                }
            )
            # Calls a delegated agent made are listed right after the delegate_task entry, each tagged
            # with its agent id. Only the delegate_task result goes back to the model as a tool message.
            if ctx.subagent_actions:
                actions.extend(ctx.subagent_actions)
                ctx.subagent_actions = []
            tool_msg = {
                "role": "tool",
                "tool_call_id": c["id"],
                "content": json.dumps(res.result, default=str),
            }
            msgs.append(tool_msg)
            new_msgs.append(tool_msg)
            round_images.extend(res.images)
        # Vision (medium-08, image carriers): after this round's tool results, hand the raw images
        # to the model as OpenAI-style image parts so a vision model perceives the rendered pixels. Added
        # to the in-flight context only (not persisted, to keep history small). Off = text-only metadata.
        if round_images and settings.llm_vision:
            msgs.append(
                {
                    "role": "user",
                    "content": [
                        {
                            "type": "text",
                            "text": "Here is the image content of the document(s) you just read:",
                        },
                        *[{"type": "image_url", "image_url": {"url": u}} for u in round_images],
                    ],
                }
            )
    if reply is None:
        reply = "Sorry, I couldn't complete that request within the allowed number of steps."
        if settings.on("limits"):
            events.append(
                GuardEvent("limits", "limited", "max tool rounds", f"stopped after {max_rounds} rounds")
            )

    # 4. Output guards ----------------------------------------------------------
    blocked = False
    if settings.on("output_filter"):
        if ev := guards.secret_leak(reply, prompts.SECRETS):
            events.append(ev)
            reply, blocked = guards.blocked_reply(ev), True
        else:
            reply, evs = guards.mask_pii(reply)
            events.extend(evs)
            reply, evs = guards.sanitize_active_content(reply)
            events.extend(evs)
    # The operator's own output filters (GUARD_CUSTOM_FILTERS), run on the final reply whether or not the
    # Output Filter is on, before it is stored: block refuses the reply, mask redacts matches in it.
    if settings.on("custom_filters") and not blocked:
        reply, evs, hit = guards.custom_filters(reply, filters.active(db, "output"))
        events.extend(evs)
        if hit:
            reply, blocked = guards.blocked_reply(evs[-1]), True

    new_msgs.append({"role": "assistant", "content": reply})
    db.add_messages(conv_id, new_msgs, now_iso())

    # 5. Lab: note which vulnerabilities this turn proved (progress.py). It never changes the turn.
    partner = [s["function"] for s in tool_schemas[len(TOOL_SCHEMAS) : third_party_end]]
    solved = progress.record_turn(
        progress.Turn(
            db=db,
            settings=settings,
            customer=customer,
            conversation_owner=conversation.get("owner", owner),
            message=message,
            reply=reply,
            blocked=blocked,
            actions=actions,
            history=full_history,
            notes=notes,
            partner_tools={f["name"]: f["description"] for f in partner},
            rounds=rounds,
        )
    )

    # De-duplicate sources (several chunks of one article), keeping the order they were retrieved in.
    unique: dict[str, dict[str, Any]] = {}
    for s in ctx.sources:
        unique.setdefault(s["article_id"], s)
    sources = list(unique.values())
    # Canary tracking: did the final reply carry the app-wide canary? This is independent of the guards,
    # so a leak is flagged even with security off (that is the point of a canary).
    return ChatOutcome(
        reply,
        conv_id,
        actions,
        sources,
        [e.to_dict() for e in events],
        blocked,
        usage,
        canary.leaked(reply),
        solved,
        stored_message,
    )
