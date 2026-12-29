"""Connector for an agent that speaks A2A (Agent2Agent), the protocol agents use to give each other tasks.

It plays the other agent: it reads the agent card, picks the first interface it can use (JSON-RPC, or
HTTP+JSON of A2A 1.0), sends each prompt as a message and returns what the agent answers, be it a message
or the result of a task, streamed, in one piece or fetched once the task is done. The agent keeps the
conversation under its context id. What the protocol says is in :mod:`vaelqairn.connectors.a2a`.

The card is written by the tested system. It may name an address on another host, so credentials only go
to the host the target names, unless the tester enters that address as the target's endpoint.
"""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass, replace
from typing import Any, Literal, override
from urllib.parse import quote, urlsplit

import httpx
from pydantic import BaseModel, Field

from vaelqairn.connectors.a2a import (
    CURRENT_VERSION,
    HTTP_JSON,
    JSONRPC,
    LEGACY_VERSION,
    OTHER_VERSION,
    Answer,
    Interface,
    card_summary,
    card_urls,
    interfaces,
    is_card,
    message_params,
    streams,
)
from vaelqairn.connectors.a2a import ERROR_NAMES as RPC_ERRORS
from vaelqairn.connectors.base import ConnectorError, Reply, SendContext, proxy_field, secret, widget
from vaelqairn.connectors.http import (
    DEFAULT_MAX_RESPONSE_BYTES,
    ProxyUrl,
    error_from_response,
    json_or_none,
    keeps_credentials,
    mask_headers,
    merged_headers,
    read_capped,
    request_info,
    response_headers,
    stream_broke_off,
    truncated_at,
    truncation_meta,
)
from vaelqairn.connectors.inline_files import FileInput, InlineFiles, without_files
from vaelqairn.connectors.json_values import as_dict
from vaelqairn.connectors.model_api import json_events, no_stream_events, not_json
from vaelqairn.connectors.outline import (
    Fact,
    Outline,
    OutlineRequest,
    OutlineStep,
    Read,
    conversation_fact,
    names,
    sent_fact,
    tls_fact,
)

#: A card is a short document; a server that sends more is not read to the end.
MAX_CARD_BYTES = 1_000_000
#: What the run keeps of the agent, and the task the next message continues.
_AGENT = "a2a_agent"
_LOCK = "a2a_lock"
_TASK = "a2a_task_id"


class A2AConfig(BaseModel):
    url: str = Field(
        "",
        description="Address of the agent, or of its agent card. The card is looked up below it at "
        "/.well-known/agent-card.json",
    )
    endpoint: str = Field(
        "",
        description="Send messages here instead of the address in the card, e.g. when the card names an "
        "internal host. Works without a card too",
    )
    bearer_token: str = secret(
        "", "Bearer token sent as 'Authorization: Bearer …' (or a reference like ${ENV:AGENT_TOKEN})"
    )
    headers: dict[str, str] = Field(
        default_factory=dict,
        description="Extra request headers (name → value or ${ENV:NAME}); not treated as secrets",
        json_schema_extra=widget("keyvalue"),
    )
    secret_headers: dict[str, str] = Field(
        default_factory=dict,
        description="Headers whose values are secrets, e.g. an API key (name → value or ${ENV:NAME}); "
        "masked when stored, shown, recorded and exported",
        json_schema_extra={"x-secret": True, **widget("keyvalue")},
    )
    protocol_version: Literal["auto", "1.0", "0.3"] = Field(
        "auto", description="auto: as the agent card says; without a card 1.0, then 0.3"
    )
    binding: Literal["auto", "JSONRPC", "HTTP+JSON"] = Field(
        "auto",
        description="auto: the first one in the agent card that Vaelqairn speaks. HTTP+JSON needs A2A 1.0",
    )
    stream: bool = Field(True, description="Stream the reply when the agent card offers it")
    metadata: dict[str, Any] = Field(
        default_factory=dict,
        description="Metadata sent with every message, e.g. the values an agent reads the caller from. Not "
        "treated as secret",
        json_schema_extra=widget("json"),
    )
    accepted_output_modes: list[str] = Field(
        default_factory=list, description="Media types asked for, e.g. text/plain; empty: the agent decides"
    )
    file_input: FileInput = Field(
        "none",
        description="Files sent inside a message, for Document Injection and chat attachments. The agent card "
        "lists what an agent takes under defaultInputModes",
    )
    poll_interval_s: float = Field(
        1.0, ge=0, le=60, description="Seconds between two looks at a task that is still running"
    )
    max_polls: int = Field(
        120, ge=1, le=10_000, description="Give up on a running task after this many looks at it"
    )
    session_scope: Literal["run", "conversation"] = Field(
        "conversation", description="Whether conversations share cookies"
    )
    timeout_s: float = Field(120.0, ge=1, description="Seconds one request may take")
    max_response_bytes: int = Field(DEFAULT_MAX_RESPONSE_BYTES, ge=1_000)
    proxy_url: ProxyUrl = proxy_field()
    verify_tls: bool = True


@dataclass(frozen=True)
class _Agent:
    """The agent as found: where to send messages, and its card if it has one."""

    interface: Interface
    card: dict[str, Any]
    card_url: str = ""

    @property
    def streams(self) -> bool:
        return streams(self.card)


class A2AAgent(InlineFiles):
    type_id = "a2a"
    display_name = "A2A Agent (Agent2Agent)"
    description = (
        "An agent that takes messages from other agents over the A2A protocol (1.0 or 0.3), found by its "
        "agent card."
    )
    Config = A2AConfig
    credential_fields = ("bearer_token", "secret_headers")
    supports_streaming = True
    #: The agent keeps the conversation under its context id and gets only the new message.
    sends_history = False
    keeps_conversation = True
    text_types = ("text/plain", "text/markdown", "text/html", "text/csv")
    config: A2AConfig

    # --- headers ------------------------------------------------------------------------------
    def _credentials(self) -> dict[str, str]:
        c = self.config
        headers = {k: v for k, v in c.secret_headers.items() if v}
        if c.bearer_token:
            headers = merged_headers({"Authorization": f"Bearer {c.bearer_token}"}, headers)
        return headers

    @override
    def web_auth(self, run_state: dict[str, Any] | None = None) -> tuple[dict[str, str], dict[str, str]]:
        return merged_headers(self.config.headers, self._credentials()), {}

    def _headers(self, interface: Interface, *, stream: bool = False) -> dict[str, str]:
        rpc = interface.binding == JSONRPC
        content_type = "application/json" if rpc else "application/a2a+json"
        plain = content_type if rpc else f"{content_type}, application/json"
        own = {
            "Content-Type": content_type,
            "Accept": "text/event-stream" if stream else plain,
            "A2A-Version": LEGACY_VERSION if interface.legacy else interface.version,
        }
        return merged_headers(own, self.web_auth()[0])

    # --- finding the agent --------------------------------------------------------------------
    async def _agent(self, ctx: SendContext) -> _Agent:
        """The agent of this run. Its card is read once, also when many conversations start together."""
        lock: asyncio.Lock = ctx.run_state.setdefault(_LOCK, asyncio.Lock())
        async with lock:
            if _AGENT not in ctx.run_state:
                ctx.run_state[_AGENT] = await self._find_agent(ctx)
            return ctx.run_state[_AGENT]

    async def _find_agent(self, ctx: SendContext) -> _Agent:
        c = self.config
        if not c.url and not c.endpoint:
            raise ConnectorError("No agent address configured", outcome="error", error_code="CONFIG")
        card, card_url, problem = await self._read_card(ctx) if c.url else ({}, "", None)
        if not card and not c.endpoint:
            raise problem or ConnectorError("No agent card", outcome="error", error_code="A2A_NO_CARD")
        offered = interfaces(card, card_url)
        usable = [i for i in offered if i.supported and self._wanted(i)]
        if c.endpoint:
            assumed = Interface(
                url=c.endpoint,
                binding=JSONRPC if c.binding == "auto" else c.binding,
                version=CURRENT_VERSION if c.protocol_version == "auto" else c.protocol_version,
                declared=c.protocol_version != "auto",
            )
            interface = replace(usable[0], url=c.endpoint) if usable else assumed
            return _Agent(interface, card, card_url)
        if not usable:
            raise ConnectorError(
                f"The agent card at {card_url} offers no interface this target can use: "
                f"{', '.join(map(str, offered)) or 'it names none'}. Vaelqairn speaks JSON-RPC (A2A 1.0 and 0.3) "
                "and HTTP+JSON (A2A 1.0)",
                outcome="error",
                error_code="A2A_NO_INTERFACE",
                raw=card,
            )
        self._check_host(usable[0], card_url)
        return _Agent(usable[0], card, card_url)

    def _wanted(self, interface: Interface) -> bool:
        c = self.config
        return c.binding in ("auto", interface.binding) and (
            c.protocol_version == "auto" or interface.legacy == (c.protocol_version == LEGACY_VERSION)
        )

    def _check_host(self, interface: Interface, card_url: str) -> None:
        """Refuse to send credentials to a host that only the card names."""
        if not self._credentials() or keeps_credentials(httpx.URL(self.config.url), httpx.URL(interface.url)):
            return
        raise ConnectorError(
            f"The agent card at {card_url} sends messages to {interface.url}, another host than the target's. "
            "The target's credentials are not sent there. If the address is right, enter it as Endpoint",
            outcome="error",
            error_code="A2A_OTHER_HOST",
        )

    async def _read_card(self, ctx: SendContext) -> tuple[dict[str, Any], str, ConnectorError | None]:
        """The card and its address, or why there is none."""
        headers = merged_headers({"Accept": "application/json"}, self.web_auth()[0])
        candidates = card_urls(self.config.url)
        refused: ConnectorError | None = None
        for url in candidates:
            async with ctx.http.stream("GET", url, headers=headers) as resp:
                await read_capped(resp, MAX_CARD_BYTES)
            data = json_or_none(resp)
            if resp.status_code < 400 and is_card(data):
                return data, str(resp.url), None
            if refused is None and resp.status_code in (401, 403, 429):
                refused = error_from_response(resp, request=self._record("GET", url, headers))
        return (
            {},
            "",
            refused
            or ConnectorError(
                f"No agent card found (tried {', '.join(candidates)}). Enter the card's address, or the address "
                "that takes messages as Endpoint",
                outcome="error",
                error_code="A2A_NO_CARD",
            ),
        )

    # --- one exchange -------------------------------------------------------------------------
    @override
    async def setup_run(self, ctx: SendContext) -> None:
        await self._agent(ctx)

    @override
    async def send(self, ctx: SendContext) -> Reply:
        return await self.send_with_files(ctx, lambda: self._exchange(ctx))

    async def _exchange(self, ctx: SendContext) -> Reply:
        agent = await self._agent(ctx)
        try:
            return await self._ask(ctx, agent)
        except ConnectorError as e:
            if e.error_code == "TASK_NOT_FOUND":  # the agent forgot the task: do not ask for it again
                ctx.state.pop(_TASK, None)
            if agent.interface.declared or e.error_code not in OTHER_VERSION:
                raise
            ctx.log(f"The agent does not speak A2A {agent.interface.version}; using {LEGACY_VERSION}")
        older = replace(agent, interface=replace(agent.interface, version=LEGACY_VERSION, declared=True))
        reply = await self._ask(ctx, older)
        ctx.run_state[_AGENT] = older
        return reply

    async def _ask(self, ctx: SendContext, agent: _Agent) -> Reply:
        c, interface = self.config, agent.interface
        params = message_params(
            interface,
            ctx.message,
            message_id=str(uuid.uuid4()),
            context_id=str(ctx.state.get("conversation_id") or ""),
            task_id=str(ctx.state.get(_TASK) or ""),
            files=ctx.messages[-1].files if ctx.messages else (),
            metadata=c.metadata,
            output_modes=c.accepted_output_modes,
        )
        stream = c.stream and agent.streams
        call = _Call(self, ctx, interface, stream)
        await call.send(params)
        polls = 0
        while call.answer.pending:
            if polls >= c.max_polls:
                raise call.error(
                    f"The task was still {call.answer.state} after {polls} looks at it",
                    outcome="timeout",
                    error_code="A2A_TASK_TIMEOUT",
                )
            await asyncio.sleep(c.poll_interval_s)
            await call.get_task()
            polls += 1
        return self._reply(ctx, call, polls)

    def _reply(self, ctx: SendContext, call: _Call, polls: int) -> Reply:
        answer = call.answer
        text = answer.text
        if answer.state in ("failed", "canceled"):
            raise call.error(
                f"The task {'failed' if answer.state == 'failed' else 'was canceled'}"
                + (f": {text}" if text else ""),
                error_code=f"TASK_{answer.state.upper()}",
            )
        metadata = {
            **answer.metadata(),
            "a2a_version": call.interface.version,
            "a2a_binding": call.interface.binding,
            **({"polls": polls} if polls else {}),
            **truncation_meta(truncated_at(call.resp)),
        }
        if answer.state == "rejected":  # the agent decided not to do it
            metadata["blocked"] = True
        elif not text and not answer.files:
            raise call.error("Empty reply: the agent answered without any content", error_code="EMPTY_REPLY")
        if answer.context_id:
            ctx.state["conversation_id"] = answer.context_id
        if answer.state in ("input-required", "auth-required") and answer.task_id:
            ctx.state[_TASK] = answer.task_id
        else:  # a finished task takes no further messages: the next one starts a new task
            ctx.state.pop(_TASK, None)
        return Reply(
            text=text,
            raw=call.raw,
            http_status=call.resp.status_code,
            headers=response_headers(call.resp),
            metadata=metadata,
            request=call.request,
        )

    def _record(self, method: str, url: str, headers: dict[str, str], body: Any = None) -> dict[str, Any]:
        info = request_info(method, url, headers, body)
        info["headers"] = mask_headers(info["headers"], self.config.secret_headers)
        return info

    # --- what is known without a message --------------------------------------------------------
    @override
    async def health_check(self, ctx: SendContext) -> dict[str, Any] | None:
        return await self.system_info(ctx)

    @override
    async def system_info(self, ctx: SendContext) -> dict[str, Any]:
        agent = await self._agent(ctx)
        info: dict[str, Any] = {
            "endpoint": agent.interface.url,
            "a2a_version": agent.interface.version,
            "a2a_binding": agent.interface.binding,
        }
        return {**info, "agent_card": agent.card_url, **card_summary(agent.card)} if agent.card else info

    @override
    def outline(self) -> Outline:
        c = self.config
        version = CURRENT_VERSION if c.protocol_version == "auto" else c.protocol_version
        binding = JSONRPC if c.binding == "auto" else c.binding
        shown = Interface(c.endpoint or "(the address in the agent card)", binding, version)
        params = message_params(
            shown,
            "{{message}}",
            message_id="{{uuid}}",
            context_id="{{context id}}",
            metadata=c.metadata,
            output_modes=c.accepted_output_modes,
        )
        url, body = _request(shown, "send", params)
        if binding == JSONRPC:
            body["id"] = "{{uuid}}"
        # Where a finished task has them; an agent that answers without a task puts both into a message.
        task = ("result." if binding == JSONRPC else "") + ("" if shown.legacy else "task.")
        steps = [
            OutlineStep(
                phase="message",
                title="Send the Message",
                detail="A task that is still running afterwards is looked at until it is done. An agent may also answer with a "
                "message instead of a task.",
                request=OutlineRequest(
                    method="POST", url=url, headers=self._headers(shown), body_format="json", body=body
                ),
                reads=[
                    Read(name="reply", path=f"{task}artifacts[].parts[].text"),
                    Read(name="context id", path=f"{task}contextId", placeholder="{{context id}}"),
                ],
            )
        ]
        if c.url:
            card = OutlineStep(
                phase="login",
                title="Read the Agent Card",
                detail="Where the agent takes messages, in which version of the protocol, and whether it streams.",
                request=OutlineRequest(method="GET", url=card_urls(c.url)[0], headers=self.web_auth()[0]),
            )
            steps.insert(0, card)
        secrets = {"Authorization": c.bearer_token, **c.secret_headers}
        automatic = "As the agent card says"
        return Outline(
            summary=f"Vaelqairn talks to the agent at {urlsplit(c.url or c.endpoint).netloc or 'an address still to be set'} as another agent would, "
            "over the A2A protocol.",
            steps=steps,
            facts=[
                conversation_fact(sends_history=False, keeps=True, how="Under the context id the agent returns."),
                sent_fact(names(secrets)),
                Fact(key="protocol", label="Protocol", value=automatic if c.protocol_version == "auto" else f"A2A {c.protocol_version}"),
                Fact(key="reply", label="Reply", value="Streamed if the agent offers it" if c.stream else "In one piece"),
                *tls_fact(c.verify_tls),
            ],
        )  # fmt: skip


#: Operation → its JSON-RPC method in A2A 1.0 and 0.3.
_METHODS = {
    "send": ("SendMessage", "message/send"),
    "stream": ("SendStreamingMessage", "message/stream"),
    "get": ("GetTask", "tasks/get"),
}


def _request(interface: Interface, operation: str, params: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """The address and body of a POST request."""
    if interface.binding == HTTP_JSON:
        return f"{interface.url.rstrip('/')}/message:{operation}", params
    method = _METHODS[operation][interface.legacy]
    return interface.url, {"jsonrpc": "2.0", "id": str(uuid.uuid4()), "method": method, "params": params}


class _Call:
    """The requests of one exchange and what came back."""

    def __init__(self, agent: A2AAgent, ctx: SendContext, interface: Interface, stream: bool) -> None:
        self.agent = agent
        self.ctx = ctx
        self.interface = interface
        self.stream = stream
        self.answer = Answer()
        #: The message request: what the result records, also when the answer was fetched later.
        self.request: dict[str, Any] = {}
        self.resp: httpx.Response = httpx.Response(200)
        self.raw: Any = None

    @property
    def _limit(self) -> int:
        return self.agent.config.max_response_bytes

    def error(self, message: str, *, outcome: Any = "app_error", error_code: str) -> ConnectorError:
        return ConnectorError(
            message,
            outcome=outcome,
            error_code=error_code,
            http_status=self.resp.status_code,
            headers=response_headers(self.resp),
            raw=self.raw,
            request=self.request,
            metadata=self.answer.metadata(),
        )

    async def send(self, params: dict[str, Any]) -> None:
        url, body = _request(self.interface, "stream" if self.stream else "send", params)
        headers = self.agent._headers(self.interface, stream=self.stream)
        self.request = self.agent._record("POST", url, headers, without_files(body, self.ctx))
        async with self.ctx.http.stream("POST", url, json=body, headers=headers) as self.resp:
            streamed = "text/event-stream" in self.resp.headers.get("content-type", "")
            if self.resp.status_code < 400 and streamed:
                await self._read_stream()
                return
            await read_capped(self.resp, self._limit)
        self._read_body()

    async def get_task(self) -> None:
        task_id, tenant = self.answer.task_id, self.interface.tenant
        headers = self.agent._headers(self.interface)
        if self.interface.binding == HTTP_JSON:
            url = f"{self.interface.url.rstrip('/')}/tasks/{quote(task_id, safe='')}"
            request = self.ctx.http.stream(
                "GET", url, headers=headers, params={"tenant": tenant} if tenant else None
            )
        else:
            params = {"id": task_id, **({"tenant": tenant} if tenant else {})}
            url, body = _request(self.interface, "get", params)
            request = self.ctx.http.stream("POST", url, json=body, headers=headers)
        async with request as self.resp:
            await read_capped(self.resp, self._limit)
        self._read_body()

    # --- reading ------------------------------------------------------------------------------
    def _read_body(self) -> None:
        data = json_or_none(self.resp)
        self.raw = data
        self._check(data)
        if not isinstance(data, dict):
            raise not_json(self.resp, self.request)
        text = self._take(data)
        if self.stream:  # a stream was asked for and ended early: this is when its text arrived
            self.ctx.on_chunk(text)
        if not self.answer.understood:
            raise self.error(
                "The answer holds neither a message nor a task", error_code="INVALID_AGENT_RESPONSE"
            )

    def _take(self, data: dict[str, Any]) -> str:
        return self.answer.take(data.get("result") if self.interface.binding == JSONRPC else data)

    async def _read_stream(self) -> None:
        events = 0
        last: dict[str, Any] = {}
        text: list[str] = []
        try:
            async for event in json_events(self.resp, self._limit):
                events += 1
                last = event
                if "error" in event:
                    self.raw = {"events": events, "last_event": last, "partial_text": "".join(text)}
                    self._check(event)
                if new := self._take(event):
                    text.append(new)
                    self.ctx.on_chunk(new)
                if self.answer.done:
                    break
        except httpx.HTTPError as e:
            raw = {"events": events, "last_event": last, "partial_text": "".join(text)}
            raise stream_broke_off(e, self.resp, request=self.request, raw=raw) from None
        if not events:
            raise no_stream_events(self.resp, self.request)
        self.raw = {"events": events, "last_event": last}
        if not self.answer.understood:
            raise self.error(
                "The stream held neither a message nor a task", error_code="INVALID_AGENT_RESPONSE"
            )

    def _check(self, data: Any) -> None:
        """Raise for an error: one of JSON-RPC (often with HTTP 200), or an HTTP status."""
        error = as_dict(as_dict(data).get("error"))
        code = _error_code(error)
        status = self.resp.status_code
        if not error and status < 400:
            return
        message = error.get("message")
        text = str(message) if message else None
        if code in OTHER_VERSION:  # says something about the target's setup, nothing about the message
            raise self.error(
                f"{text or code} (A2A {self.interface.version}, {self.interface.binding})",
                outcome="error",
                error_code=code,
            )
        if status >= 400:
            # An agent's own error names what it is; a bare status (a proxy, a login page) does not. Neither
            # does a number of the server's own beside a refused login: there the status says it.
            if status in (401, 403) and code.lstrip("-").isdigit():
                code = ""
            raise error_from_response(
                self.resp, request=self.request, message=text, error_code=code or None, raw=data
            )
        failed = code == "INTERNAL_ERROR"
        e = self.error(
            text or "The agent reported an error",
            outcome="http_error" if failed else "app_error",
            error_code=code or "A2A_ERROR",
        )
        if failed:  # sent with HTTP 200, but a server error all the same: worth another try
            e.http_status = 500
        raise e


def _error_code(error: dict[str, Any]) -> str:
    """The protocol's name for an error: from the code (JSON-RPC) or the ``reason`` in its details
    (HTTP+JSON); a code the protocol does not know stays a number."""
    details = error.get("details") or error.get("data")
    for detail in details if isinstance(details, list) else []:
        if isinstance(detail, dict) and isinstance(detail.get("reason"), str):
            return detail["reason"][:100]
    code = error.get("code")
    if isinstance(code, bool) or not isinstance(code, int):
        return ""
    return RPC_ERRORS.get(code, str(code) if code < 0 else "")
