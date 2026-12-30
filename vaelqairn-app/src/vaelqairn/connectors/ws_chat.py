"""Declarative WebSocket chat connector (``ws_chat``), with a Socket.IO mode.

Many chat widgets talk over a WebSocket instead of one HTTP request per message: the page opens a
connection, sends a frame per message and the server answers with one or more frames (often a
stream of tokens, then an end frame). This connector does the same, configured like ``http_chat``
(it shares its templates, auth header, cookie jar, setup and session-init requests, conversation
ids, response mappings and the HTTP upload request):

* **Connection.** ``url`` (ws:// or wss://, placeholders allowed), ``headers`` / ``secret_headers`` /
  auth header / ``cookies`` on the handshake, ``subprotocols``. One connection per conversation, per
  run (exchanges take turns) or per message (``connect_scope``). A closed connection is reopened
  on the next message; one that closes after a message was sent fails that message (the server may
  have got it). ``init_frames`` are sent after connecting; ``ready_match`` waits for a frame.
* **Sending.** ``send_template`` (JSON, sent as JSON text, or a string sent as is) with the same
  placeholders as ``http_chat`` (``{{message}}``, ``{{conversation_id}}``, ``{{history}}``, …).
* **Reply assembly.** ``frame_filter`` (JMESPath) picks the reply frames, ``text_path`` the text in
  each (``stream_mode`` as for SSE). The reply ends at an end frame (``end_match`` / ``done_marker``),
  after ``idle_timeout_s`` of silence (``end_mode = idle``) or with the first reply frame.
* **Keepalive.** WebSocket pings are answered and sent (``keepalive_s``); application pings
  (``ping_match``) are answered with ``pong_template``.
* **Socket.IO** (``protocol = socketio``): Engine.IO v4 framing over the WebSocket (``0`` open,
  ``2``/``3`` ping/pong, ``4`` message) carrying Socket.IO v5 packets (``40`` namespace connect,
  ``42["event", …]`` events, ``43`` acks, ``44`` connect errors). Each received event is seen by the
  paths as ``{"event", "data", "args", "namespace"}``.

Every exchange records the frames it sent (``request.frames``) and received (``raw.frames``), each
with its time in ms since the message was sent; credentials are scrubbed as in ``http_chat``.

The framing, the connection and the reply assembly live in :mod:`vaelqairn.connectors.declarative`
(``socketio``, ``ws_link``, ``ws_reply``).
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from time import perf_counter
from typing import Any, override

import httpx
from httpx_ws import WebSocketDisconnect, WebSocketUpgradeError
from pydantic import BaseModel

from vaelqairn.connectors.base import ConnectorError, Outcome, Reply, RequestChange, SendContext
from vaelqairn.connectors.declarative import (
    DeclarativeConnector,
    TemplateContext,
    render_template,
    render_url,
)
from vaelqairn.connectors.declarative.cookies import jar_cookie_header
from vaelqairn.connectors.declarative.mapping import (
    adopt_conversation_id,
    is_empty_reply,
    latest_value,
    read_evidence,
    read_metadata,
    read_stream_tool_calls,
    read_usage,
)
from vaelqairn.connectors.declarative.outline import ws_outline
from vaelqairn.connectors.declarative.socketio import (
    NO_DATA,
    SIO_ACK,
    SIO_CONNECT,
    SIO_CONNECT_ERROR,
    SIO_DISCONNECT,
    SIO_EVENT,
    decode_sio,
    encode_sio,
    http_url,
    sio_frame,
    socketio_url,
)
from vaelqairn.connectors.declarative.templating import stringify
from vaelqairn.connectors.declarative.ws_config import WsChatConfig
from vaelqairn.connectors.declarative.ws_link import (
    Closed,
    Frame,
    WsLink,
    WsSendError,
    clip,
    handshake_error,
)
from vaelqairn.connectors.declarative.ws_reply import ReplyAssembler, truthy
from vaelqairn.connectors.http import merged_headers, truncation_meta
from vaelqairn.connectors.json_paths import path_note
from vaelqairn.connectors.json_values import loads
from vaelqairn.connectors.outline import Outline
from vaelqairn.util import plural

__all__ = ["WsChat", "WsChatConfig"]

#: Where a conversation's (or, in ``run_state``, the run's) connection lives; never a template value.
_LINK_KEY = "__ws_link__"
#: Frames recorded per exchange (the reply itself is never cut).
MAX_FRAMES = 500
#: Frames that arrived between exchanges, recorded with the next one.
_MAX_BEFORE = 50


def _ms_since(t0: float, t: float) -> float:
    return round((t - t0) * 1000, 2)


@dataclass
class _Handshake:
    """The frames of one connection's set-up (Socket.IO connect, init frames, ready frame), timed in ms
    since connecting; recorded with the connection's first exchange."""

    link: WsLink
    t0: float
    timeout_s: float
    #: The scrubbed connect request, for errors.
    request: dict[str, Any]
    sent: list[dict[str, Any]] = field(default_factory=list)
    received: list[dict[str, Any]] = field(default_factory=list)

    async def send(self, text: str) -> None:
        await self.link.send_text(text)
        self.sent.append({"t_ms": _ms_since(self.t0, perf_counter()), "data": clip(text)})

    def take(self, item: Frame | Closed) -> Frame:
        """Record a received frame; a close fails the connect."""
        if isinstance(item, Closed):
            raise ConnectorError(
                f"The WebSocket closed while connecting: {item.reason}",
                outcome="network_error",
                error_code="WS_CLOSED",
                request=self.request,
                raw={"received": self.received},
            )
        self.received.append({"t_ms": _ms_since(self.t0, item.t), **item.record})
        return item

    async def wait_for(self, pred: Callable[[Frame], bool], what: str) -> Frame:
        """The first frame for which ``pred`` holds; raises after ``timeout_s`` since connecting."""
        deadline = self.t0 + self.timeout_s
        while True:
            item = await self.link.next(deadline - perf_counter())
            if item is None:
                raise ConnectorError(
                    f"No {what} within {self.timeout_s:g} s after connecting",
                    outcome="timeout",
                    error_code="WS_CONNECT_TIMEOUT",
                    request=self.request,
                    raw={"received": self.received},
                )
            if pred(frame := self.take(item)):
                return frame

    async def settle(self, wait_s: float) -> None:
        """Set aside what arrives in the next ``wait_s`` seconds (e.g. a greeting)."""
        until = perf_counter() + wait_s
        while wait_s and (item := await self.link.next(until - perf_counter())) is not None:
            self.take(item)


@dataclass
class _Exchange:
    """One message and the frames received for it."""

    link: WsLink
    assembler: ReplyAssembler
    request: dict[str, Any]
    #: Frames that arrived since the previous exchange.
    before: list[Frame]
    t0: float = field(default_factory=perf_counter)
    received: list[dict[str, Any]] = field(default_factory=list)
    frame_count: int = 0
    cut: bool = False

    def take(self, item: Frame) -> None:
        self.frame_count += 1
        if len(self.received) < MAX_FRAMES:
            self.received.append({"t_ms": _ms_since(self.t0, item.t), **item.record})

    def raw(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "frames": self.received[:MAX_FRAMES],
            "frame_count": self.frame_count,
            "ended_by": self.assembler.ended,
            "subprotocol": self.link.subprotocol,
        }
        if self.before:
            out["before"] = [f.record for f in self.before[:_MAX_BEFORE]]
        if self.link.pings_answered:
            out["pings_answered"] = self.link.pings_answered
        return out


class WsChat(DeclarativeConnector[WsChatConfig]):
    type_id = "ws_chat"
    display_name = "WebSocket Chat"
    description = (
        "A chat widget that talks over a WebSocket or Socket.IO connection, configured with templates and "
        "JMESPath mappings — no code needed."
    )
    Config = WsChatConfig

    def __init__(self, config: BaseModel | dict[str, Any]) -> None:
        super().__init__(config)
        self._links: set[WsLink] = set()
        self._connect_locks: dict[int, asyncio.Lock] = {}
        self._ack_ids = 0

    @override
    def outline(self) -> Outline:
        return ws_outline(self.config)

    # --- frames ------------------------------------------------------------------------------
    @property
    def _namespace(self) -> str:
        return self.config.sio_namespace or "/"

    def _frame_text(self, value: Any) -> str:
        """A value as the text of a sent frame (JSON unless a string), with ``frame_delimiter``."""
        text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
        c = self.config
        if c.frame_delimiter and c.protocol == "websocket" and not text.endswith(c.frame_delimiter):
            text += c.frame_delimiter
        return text

    def _encode_out(self, frame: Any, tctx: TemplateContext) -> str:
        """An init frame: Socket.IO ``["event", payload…]`` → an event packet; else JSON or text."""
        value = render_template(frame, tctx, omit_null=self.config.omit_null_fields)
        if (
            self.config.protocol == "socketio"
            and isinstance(value, list)
            and value
            and isinstance(value[0], str)
        ):
            return encode_sio(SIO_EVENT, self._namespace, value)
        return self._frame_text(value)

    @override
    def can_change_requests(self) -> bool:
        return self.config.send_format == "json" and isinstance(self.config.send_template, dict)

    def _message_frame(
        self, tctx: TemplateContext, change: RequestChange | None = None
    ) -> tuple[str, int | None]:
        """The frame that sends the message, and the Socket.IO ack id it asks for (if any)."""
        c = self.config
        payload = render_template(c.send_template, tctx, omit_null=c.omit_null_fields)
        if change is not None:
            payload = self._changed(payload, change)
        if c.send_format == "text" or isinstance(c.send_template, str):
            payload = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False)
        if c.protocol != "socketio":
            return self._frame_text(payload), None
        ack_id: int | None = None
        if c.sio_ack:
            self._ack_ids += 1
            ack_id = self._ack_ids
        return encode_sio(SIO_EVENT, self._namespace, [c.sio_send_event, payload], ack_id), ack_id

    async def _on_raw(self, link: WsLink, data: str | bytes) -> list[Frame | Closed]:
        """Answer pings and decode one received message (runs in the connection's task)."""
        c = self.config
        if isinstance(data, bytes):
            if c.protocol == "socketio":  # Engine.IO v4: a binary frame is attachment data, never a packet
                return [Frame(None, {"binary_bytes": len(data)})]
            try:
                data = data.decode("utf-8")
            except UnicodeDecodeError:
                return [Frame(None, {"binary_bytes": len(data)})]
        if c.protocol == "socketio":
            return await self._on_engineio(link, data)
        if c.frame_delimiter and c.frame_delimiter in data:
            out: list[Frame | Closed] = []
            for part in data.split(c.frame_delimiter):
                if part.strip():
                    out.extend(await self._on_message(link, part))
            return out
        return await self._on_message(link, data)

    async def _on_message(self, link: WsLink, data: str) -> list[Frame | Closed]:
        c = self.config
        try:
            frame: Any = loads(data)
        except ValueError:
            frame = data
        if not isinstance(frame, (dict, list, str)):  # "4", "true", "null": plain text that parses as JSON
            frame = data
        if c.ping_match and truthy(frame, c.ping_match):
            if c.pong_template is not None:
                await link.send_text(self._frame_text(render_template(c.pong_template, {"frame": frame})))
            link.pings_answered += 1
            return []
        return [Frame(frame, {"data": clip(frame)})]

    async def _on_engineio(self, link: WsLink, data: str) -> list[Frame | Closed]:
        kind, payload = data[:1], data[1:]
        match kind:
            case "2":  # ping → pong with the same payload (Engine.IO v4: the server pings)
                await link.send_text("3" + payload)
                link.pings_answered += 1
                return []
            case "3" | "5" | "6":  # pong, upgrade, noop
                return []
            case "1":
                return [Closed("closed by the server (Engine.IO close)")]
            case "0":
                try:
                    info = loads(payload)
                except ValueError:
                    info = payload
                return [Frame(None, {"packet": clip(data)}, control={"open": info})]
            case "4":
                return await self._on_socketio(link, data, payload)
            case _:
                return [Frame(data, {"packet": clip(data)})]

    async def _on_socketio(self, link: WsLink, data: str, payload: str) -> list[Frame | Closed]:
        """An Engine.IO message: a Socket.IO packet."""
        record: dict[str, Any] = {"packet": clip(data)}
        packet = decode_sio(payload)
        if packet is None:
            return [Frame(payload, record)]
        ns = self._namespace
        if packet["type"] == SIO_CONNECT:
            return [Frame(None, record, control={"connect": packet["namespace"], "data": packet["data"]})]
        if packet["type"] == SIO_CONNECT_ERROR:
            return [
                Frame(None, record, control={"connect_error": packet["namespace"], "data": packet["data"]})
            ]
        if packet["type"] == SIO_DISCONNECT and packet["namespace"] == ns:
            return [Closed(f"disconnected from the namespace {ns} by the server")]
        frame = sio_frame(packet)
        if frame is None:
            return [Frame(packet, record)]
        if "event" in frame and packet["id"] is not None:
            # The server asked for an acknowledgment: send an empty one, as a client callback would.
            await link.send_text(encode_sio(SIO_ACK, packet["namespace"], [], packet["id"]))
        record["data"] = clip(frame)
        return [Frame(frame, record)]

    # --- connection ---------------------------------------------------------------------------
    def _holder(self, ctx: SendContext) -> dict[str, Any] | None:
        """Where the connection is kept: the run's state, the conversation's, or nowhere (per message)."""
        match self.config.connect_scope:
            case "message":
                return None
            case "run":
                return ctx.run_state
            case _:
                return ctx.state

    async def _get_link(self, ctx: SendContext) -> tuple[WsLink, dict[str, Any] | None]:
        """The connection to use (opened when there is none or it closed) and the connect record of a
        new one (``None`` when reused)."""
        holder = self._holder(ctx)
        if holder is None:
            return await self._connect(ctx)
        async with self._connect_locks.setdefault(id(holder), asyncio.Lock()):
            link = holder.get(_LINK_KEY)
            if isinstance(link, WsLink) and not link.closed:
                return link, None
            if isinstance(link, WsLink):
                ctx.log(f"WebSocket closed ({link.close_reason}); reconnecting")
                self._links.discard(link)
            link, info = await self._connect(ctx)
            holder[_LINK_KEY] = link
            return link, info

    def _url(self, tctx: TemplateContext) -> str:
        c = self.config
        url = render_url(c.url, tctx, render_template(c.query, tctx) or None)
        return socketio_url(url) if c.protocol == "socketio" else url

    async def _connect(self, ctx: SendContext) -> tuple[WsLink, dict[str, Any]]:
        """Open a connection and run its set-up; returns it with the connect record."""
        c = self.config
        if not c.url:
            raise ConnectorError("No URL configured", outcome="error", error_code="CONFIG")
        tctx = self._template_ctx(ctx)
        url = self._url(tctx)
        run_level = c.connect_scope == "run"
        headers = merged_headers(self._headers(tctx), self._auth_headers())
        jar = self._jar(ctx, run_level=run_level)
        if jar is not None:
            # Cookies are matched against the https form of the URL (Secure cookies go to wss).
            cookie = jar_cookie_header(headers, jar, httpx.URL(http_url(url)))
            headers = {k: v for k, v in headers.items() if k.lower() != "cookie"}
            if cookie:
                headers["Cookie"] = cookie
        record = self._record(ctx, "WEBSOCKET", http_url(url), headers, None, run_level=run_level)
        record.update(url=url, subprotocols=list(c.subprotocols))
        subprotocols = [stringify(render_template(p, tctx)) for p in c.subprotocols]
        # Generous: the rest of a reply cut at Max Response Bytes may still arrive before the next message.
        unread = max(4 * self.config.max_response_bytes, 32 * 1024 * 1024)
        link = WsLink(url, self._on_raw, max_unread_bytes=unread, max_message_bytes=c.max_response_bytes)
        self._links.add(link)
        t0 = perf_counter()
        await self._open_link(ctx, link, headers, subprotocols, record)
        if jar is not None and link.response is not None:
            jar.update(link.response)
        handshake = _Handshake(link, t0, c.timeout_s, self._scrub(record))
        try:
            await self._set_up(handshake, tctx)
        except BaseException:
            await self._drop(link)
            raise
        ctx.log(f"WebSocket connected to {self._scrub(url)}")
        info = {
            "request": record,
            "subprotocol": link.subprotocol,
            "sent": handshake.sent,
            "received": handshake.received,
        }
        return link, info

    async def _open_link(
        self,
        ctx: SendContext,
        link: WsLink,
        headers: dict[str, str],
        subprotocols: list[str],
        record: dict[str, Any],
    ) -> None:
        """The WebSocket handshake, its failures as classified errors."""
        c = self.config
        try:
            await link.open(
                ctx.http,
                headers=headers,
                subprotocols=subprotocols,
                keepalive_s=c.keepalive_s,
                timeout_s=c.timeout_s,
            )
        except WebSocketUpgradeError as e:
            self._links.discard(link)
            error = handshake_error(e, self._scrub(record))
            if c.protocol == "socketio" and e.response.status_code in (400, 500):
                error.message += (
                    " (Socket.IO needs a 3.x or later server: 2.x and python-socketio 4 speak Engine.IO 3, "
                    "which isn't supported)"
                )
                error.args = (error.message,)
            raise error from None
        except WebSocketDisconnect as e:  # closed before accepting: an HTTP 403 in ASGI terms
            self._links.discard(link)
            raise ConnectorError(
                f"WebSocket handshake refused: the server closed the connection (code {e.code})",
                outcome="error",
                http_status=403,
                error_code="WS_HANDSHAKE",
                request=self._scrub(record),
            ) from None
        except BaseException:
            self._links.discard(link)
            raise

    async def _set_up(self, handshake: _Handshake, tctx: TemplateContext) -> None:
        """After the handshake: the Socket.IO namespace connect, ``init_frames``, ``ready_match`` and
        ``connect_wait_s``."""
        c = self.config
        if c.protocol == "socketio":
            await self._sio_connect(handshake, tctx)
        for frame in c.init_frames:
            await handshake.send(self._encode_out(frame, tctx))
        if c.ready_match:
            await handshake.wait_for(
                lambda f: truthy(f.frame, c.ready_match), f"ready frame ({c.ready_match})"
            )
        await handshake.settle(c.connect_wait_s)

    async def _sio_connect(self, handshake: _Handshake, tctx: TemplateContext) -> None:
        """Wait for Engine.IO's open packet, then connect to the namespace (with ``sio_auth``)."""
        c = self.config
        ns = self._namespace
        await handshake.wait_for(lambda f: bool(f.control and "open" in f.control), "Engine.IO open packet")
        auth = render_template(c.sio_auth, tctx, omit_null=c.omit_null_fields) if c.sio_auth else NO_DATA
        await handshake.send(encode_sio(SIO_CONNECT, ns, auth))
        answer = await handshake.wait_for(
            lambda f: bool(f.control and f.control.get("connect", f.control.get("connect_error")) == ns),
            f"answer to the Socket.IO connect ({ns})",
        )
        if answer.control and "connect_error" in answer.control:
            detail = answer.control.get("data")
            message = detail.get("message") if isinstance(detail, dict) else detail
            raise ConnectorError(
                f"Socket.IO refused the connection to {ns}: {message or 'connect error'}",
                outcome="error",  # a refused connect (auth) is no answer to a message
                error_code="SIO_CONNECT_ERROR",
                request=handshake.request,
                raw={"received": handshake.received},
            )

    async def _drop(self, link: WsLink) -> None:
        self._links.discard(link)
        await link.close()

    # --- lifecycle ----------------------------------------------------------------------------
    @override
    async def end_conversation(self, ctx: SendContext) -> dict[str, Any] | None:
        self._connect_locks.pop(id(ctx.state), None)
        link = ctx.state.pop(_LINK_KEY, None)
        if isinstance(link, WsLink):
            await self._drop(link)
        return None

    @override
    async def close_run(self, ctx: SendContext) -> None:
        links, self._links = list(self._links), set()
        await asyncio.gather(*(link.close() for link in links), return_exceptions=True)

    # --- send ---------------------------------------------------------------------------------
    @override
    async def send(self, ctx: SendContext) -> Reply:
        """One message. A reused connection that turns out to be closed (the server hung up after the
        previous reply) is replaced once, as long as the message could not be sent on it. One that closes
        after the message went out fails the exchange (``WS_CLOSED``): the server may have received it, so
        sending it again here would make it arrive twice, uncounted and unpaced. That is the run's retry."""
        for attempt in (0, 1):
            link, connect = await self._get_link(ctx)
            try:
                async with link.lock:
                    if link.closed and connect is None and attempt == 0:
                        continue  # closed while waiting for the previous exchange
                    return await self._exchange(ctx, link, connect)
            except WsSendError:
                if connect is not None or attempt:
                    raise
                ctx.log(f"WebSocket closed ({link.close_reason}); sending on a new connection")
            finally:
                if self.config.connect_scope == "message":
                    await self._drop(link)
        raise ConnectorError(
            "The WebSocket connection keeps closing", outcome="network_error", error_code="WS_CLOSED"
        )

    @staticmethod
    def _exchange_request(link: WsLink, out: str, connect: dict[str, Any] | None) -> dict[str, Any]:
        """The request recorded for an exchange; a new connection's handshake and set-up included."""
        request: dict[str, Any] = {
            "method": "WEBSOCKET",
            "url": link.url,
            "connection": "new" if connect else "reused",
            "frames": [{"t_ms": 0.0, "data": clip(out)}],
        }
        if connect:
            connect_request = connect["request"]
            request.update(
                headers=connect_request.get("headers", {}),
                subprotocols=connect_request.get("subprotocols", []),
                connect={
                    "subprotocol": connect["subprotocol"],
                    "sent": connect["sent"],
                    "received": connect["received"],
                },
            )
            if "cookies" in connect_request:
                request["cookies"] = connect_request["cookies"]
        return request

    def _failure(self, ex: _Exchange, message: str, outcome: Outcome, code: str | None) -> ConnectorError:
        asm = ex.assembler
        return ConnectorError(
            message,
            outcome=outcome,
            error_code=code,
            request=ex.request,
            raw={**self._scrub(ex.raw()), "partial_text": asm.text.text},
            metadata=self._frame_metadata(asm),
        )

    async def _exchange(self, ctx: SendContext, link: WsLink, connect: dict[str, Any] | None) -> Reply:
        c = self.config
        tctx = self._template_ctx(ctx)
        before = link.drain()
        out, ack_id = self._message_frame(tctx, ctx.change)
        request = self._scrub(self._exchange_request(link, out, connect))
        ex = _Exchange(link, ReplyAssembler(c, ack_id), request, before)
        start_bytes = link.bytes_received
        await link.send_text(out)
        await self._receive(ctx, ex, start_bytes)
        asm = ex.assembler
        if asm.error:
            message, code = asm.error
            raise self._failure(ex, message, "app_error", code)
        calls = read_stream_tool_calls(c, asm.json_frames)
        meta = self._frame_metadata(asm)
        if not asm.reply_frames and not calls and not meta.get("blocked"):  # a guard block has no text
            raise self._failure(
                ex,
                "No reply frame: no received frame matched the Frame Filter and Text Path"
                + path_note("Frame Filter", c.frame_filter)
                + path_note("Text Path", c.text_path)
                + (f"; the reply was cut at Max Response Bytes ({c.max_response_bytes:,})" if ex.cut else ""),
                "app_error",
                "REPLY_NOT_FOUND",
            )
        if ex.cut:
            meta.update(truncation_meta(c.max_response_bytes))
        if is_empty_reply(c, asm.text.text, calls, meta):
            raise self._failure(
                ex,
                f"Empty reply: {plural(asm.reply_frames, 'reply frame')} without text at Text Path "
                f"'{c.text_path or '(the whole frame)'}'",
                "app_error",
                "EMPTY_REPLY",
            )
        return Reply(
            text=asm.text.text,
            raw=self._scrub(ex.raw()),
            # Each count from the latest frame that has it (they may arrive in different frames).
            usage=read_usage(c, lambda path: latest_value(asm.json_frames, path)),
            metadata={**meta, **read_evidence(c, asm.json_frames, calls)},
            request=request,
            tool_calls=calls,
        )

    async def _receive(self, ctx: SendContext, ex: _Exchange, start_bytes: int) -> None:
        """Feed received frames to the assembler until the reply ended (or raise on a timeout, a
        close before any reply frame, or a Socket.IO connect error)."""
        c = self.config
        link, asm = ex.link, ex.assembler
        deadline = ex.t0 + c.timeout_s
        last_reply = ex.t0
        while not asm.ended:
            now = perf_counter()
            wait = deadline - now
            if c.end_mode == "idle" and asm.answered:
                wait = min(wait, last_reply + c.idle_timeout_s - now)
            item = await link.next(wait)
            if item is None:
                if c.end_mode == "idle" and asm.answered and perf_counter() < deadline:
                    asm.ended = "idle"
                    return
                # The reply may still come: on this connection it would be read as the answer to the
                # next message, so the connection is closed (the next message reconnects).
                await link.close()
                raise self._failure(
                    ex, f"No complete reply within {c.timeout_s:g} s", "timeout", "WS_REPLY_TIMEOUT"
                )
            if isinstance(item, Closed):
                if link.too_large:  # one message alone passed the cap: cut, like a reply that doesn't end
                    asm.ended, ex.cut = "max_response_bytes", True
                    return
                if asm.answered:
                    asm.ended = "closed"
                    return
                raise self._failure(
                    ex, f"The WebSocket closed before a reply: {item.reason}", "network_error", "WS_CLOSED"
                )
            ex.take(item)
            if item.control and "connect_error" in item.control:
                raise self._failure(
                    ex,
                    f"Socket.IO connect error: {item.control.get('data')}",
                    "error",
                    "SIO_CONNECT_ERROR",
                )
            if item.control:
                continue
            count = asm.answered
            if new := asm.feed(item.frame):
                ctx.on_chunk(new)
            if asm.answered > count:  # text, a tool call or a guard block: the reply is under way
                last_reply = item.t
            if isinstance(item.frame, (dict, list)):
                adopt_conversation_id(c, ctx.state, item.frame)
            if not asm.ended and link.bytes_received - start_bytes > c.max_response_bytes:
                # A reply that doesn't end: keep what came, stop listening (the next message reconnects).
                asm.ended, ex.cut = "max_response_bytes", True
                await link.close()

    def _frame_metadata(self, asm: ReplyAssembler) -> dict[str, Any]:
        return read_metadata(self.config, lambda path: latest_value(asm.json_frames, path))
