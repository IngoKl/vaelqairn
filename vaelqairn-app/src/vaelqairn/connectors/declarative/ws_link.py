"""One WebSocket connection of ``ws_chat``, owned by a background task.

httpx-ws runs anyio task groups that must be entered and left in one task, while messages come from
many (and the chat runs each exchange in its own), so :class:`WsLink` keeps the connection in a task
of its own and hands received frames over through a queue.
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Awaitable, Callable, Generator
from dataclasses import dataclass, field
from time import perf_counter
from typing import Any, override

import httpx
import wsproto
import wsproto.connection
import wsproto.events
import wsproto.utilities
from httpx_ws import (
    AsyncWebSocketSession,
    HTTPXWSException,
    WebSocketDisconnect,
    WebSocketUpgradeError,
    aconnect_ws,
)

from vaelqairn.connectors.base import ConnectorError, Outcome
from vaelqairn.connectors.declarative.socketio import http_url
from vaelqairn.connectors.declarative.templating import wire_headers
from vaelqairn.connectors.http import parse_retry_after, response_headers

log = logging.getLogger(__name__)

#: Characters of a recorded frame (the reply itself is never cut).
MAX_FRAME_CHARS = 20_000
#: Read size per network read (not a message size limit: fragments are joined, see :class:`_Arriving`).
_READ_BYTES = 1 << 20
#: Seconds :meth:`WsLink.close` waits for the connection task to finish.
_CLOSE_WAIT_S = 5


@dataclass
class Frame:
    """A received frame: ``frame`` is what the paths see, ``record`` what is stored."""

    frame: Any
    record: dict[str, Any]
    t: float = field(default_factory=perf_counter)
    #: A Socket.IO control packet: ``{"open": …}``, ``{"connect": ns, …}`` or ``{"connect_error": ns, …}``.
    control: dict[str, Any] | None = None


@dataclass
class Closed:
    """The connection closed (put in the queue last)."""

    reason: str


#: Decodes one received message into frames (and answers pings); runs in the connection's task.
Handler = Callable[["WsLink", str | bytes], Awaitable[list[Frame | Closed]]]


def clip(value: Any) -> Any:
    """A sent or received value as recorded: long text cut, a large JSON value as a preview."""
    if isinstance(value, str) and len(value) > MAX_FRAME_CHARS:
        return value[:MAX_FRAME_CHARS] + "…"
    if isinstance(value, (dict, list)):
        text = json.dumps(value, ensure_ascii=False)
        if len(text) > MAX_FRAME_CHARS:
            return {"truncated": True, "preview": text[:MAX_FRAME_CHARS]}
    return value


def _leaf(e: BaseException) -> BaseException:
    """The first exception inside (nested) exception groups, as anyio raises them."""
    while isinstance(e, BaseExceptionGroup) and e.exceptions:
        e = e.exceptions[0]
    return e


class WsSendError(ConnectorError):
    """A frame that could not be sent, because the connection is closed (``WS_CLOSED``): the server did
    not get it, so sending it on a new connection cannot make it arrive twice."""

    def __init__(self, message: str) -> None:
        super().__init__(message, outcome="network_error", error_code="WS_CLOSED")


def handshake_error(e: WebSocketUpgradeError, request: dict[str, Any]) -> ConnectorError:
    """A refused WebSocket handshake (the server answered with an HTTP status instead of 101)."""
    resp = e.response
    status = resp.status_code
    # A refused handshake (wrong origin, missing auth) is no answer to a message: ``error``, unless it
    # is a rate limit or a server failure, which a later attempt may get past.
    outcome: Outcome = "rate_limited" if status == 429 else ("http_error" if status >= 500 else "error")
    return ConnectorError(
        f"WebSocket handshake failed: HTTP {status} {resp.reason_phrase}".strip(),
        outcome=outcome,
        http_status=status,
        error_code="WS_HANDSHAKE",
        retry_after_s=parse_retry_after(resp.headers.get("retry-after")),
        headers=response_headers(resp),
        request=request,
    )


class _Arriving(wsproto.connection.Connection):
    """wsproto's connection with a cap on the message that is still arriving. httpx-ws joins the pieces
    of a message (fragments, or one frame read in parts) until its last one came, without a limit, so a
    server that never ends a message would fill the memory. Past :attr:`limit` the pieces are dropped
    instead of handed on, and :attr:`on_over` is called once."""

    #: Bytes one message may have (text: characters, as wsproto hands it on); 0: no limit.
    limit = 0
    on_over: Callable[[], None] | None = None
    _size = 0
    _over = False

    @override
    def events(self) -> Generator[wsproto.events.Event]:
        for event in super().events():
            if isinstance(event, wsproto.events.Message) and self._too_large(event):
                continue
            yield event

    def _too_large(self, piece: wsproto.events.Message[Any]) -> bool:
        if self._over:
            return True  # the connection is being closed: nothing more is taken
        self._size += len(piece.data)
        if 0 < self.limit < self._size:
            self._over = True
            if self.on_over is not None:
                self.on_over()
            return True
        if piece.message_finished:
            self._size = 0
        return False


class _Session(AsyncWebSocketSession):
    """httpx-ws's session, reading through :class:`_Arriving` (``aconnect_ws(session_class=…)``)."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        # Nothing was read yet: the receiving task starts when the session is entered.
        self.arriving = _Arriving(wsproto.ConnectionType.CLIENT)
        self.connection = self.arriving


class WsLink:
    """One WebSocket connection, owned by a background task; frames arrive in :attr:`queue`."""

    def __init__(
        self, url: str, handler: Handler, *, max_unread_bytes: int = 0, max_message_bytes: int = 0
    ) -> None:
        self.url = url
        self.handler = handler
        #: The connection is closed when one message grows past this while it arrives (0: no limit);
        #: :attr:`too_large` then says so. Complete messages are counted by whoever reads them.
        self.max_message_bytes = max_message_bytes
        self.too_large = False
        #: The connection is closed when this much has arrived that nothing read (0: no limit): a
        #: server that keeps pushing between messages would otherwise fill the memory.
        self.max_unread_bytes = max_unread_bytes
        self._unread_bytes = 0
        self.queue: asyncio.Queue[Frame | Closed] = asyncio.Queue()
        #: Held for an exchange, so exchanges on a shared connection take turns.
        self.lock = asyncio.Lock()
        self.closed = False
        self.close_reason = ""
        self.subprotocol: str | None = None
        self.response: httpx.Response | None = None
        self.pings_answered = 0
        #: Bytes of all frames received so far (``max_response_bytes`` is checked per exchange).
        self.bytes_received = 0
        self._ws: AsyncWebSocketSession | None = None
        self._stop = asyncio.Event()
        self._task: asyncio.Task[None] | None = None

    async def open(
        self,
        client: httpx.AsyncClient,
        *,
        headers: dict[str, str],
        subprotocols: list[str],
        keepalive_s: float,
        timeout_s: float,
    ) -> None:
        """Connect; raises the handshake's failure (e.g. :class:`WebSocketUpgradeError`) or a timeout."""
        ready: asyncio.Future[None] = asyncio.get_running_loop().create_future()
        # A failure after we stopped waiting (timeout, cancellation) is not an unretrieved error.
        ready.add_done_callback(lambda f: f.cancelled() or f.exception())
        # Unnamed after the URL, which may carry a token (task names show up in asyncio's own logging).
        self._task = asyncio.create_task(self._run(client, headers, subprotocols, keepalive_s, ready))
        try:
            async with asyncio.timeout(timeout_s):
                await asyncio.shield(ready)
        except TimeoutError:
            await self.close()
            raise ConnectorError(
                f"WebSocket handshake: no answer within {timeout_s:g} s",
                outcome="timeout",
                error_code="WS_CONNECT_TIMEOUT",
            ) from None
        except BaseException:
            await self.close()
            raise

    async def _run(
        self,
        client: httpx.AsyncClient,
        headers: dict[str, str],
        subprotocols: list[str],
        keepalive_s: float,
        ready: asyncio.Future[None],
    ) -> None:
        try:
            async with aconnect_ws(
                http_url(self.url),
                client,
                headers=wire_headers(headers),
                subprotocols=subprotocols or None,
                keepalive_ping_interval_seconds=keepalive_s or None,
                keepalive_ping_timeout_seconds=keepalive_s or None,
                max_message_size_bytes=_READ_BYTES,
                session_class=_Session,
            ) as ws:
                ws.arriving.limit, ws.arriving.on_over = self.max_message_bytes, self._message_too_large
                self._ws, self.subprotocol, self.response = ws, ws.subprotocol, ws.response
                if not ready.done():
                    ready.set_result(None)
                pump = asyncio.create_task(self._pump(ws))
                stop = asyncio.create_task(self._stop.wait())
                await asyncio.wait({pump, stop}, return_when=asyncio.FIRST_COMPLETED)
                for t in (pump, stop):
                    t.cancel()
                await asyncio.gather(pump, stop, return_exceptions=True)
        except BaseException as e:  # reported to the waiting exchange, or to the queue
            err = _leaf(e)
            if isinstance(err, asyncio.CancelledError):
                if not ready.done():
                    ready.cancel()
                raise
            if not ready.done():
                ready.set_exception(err)
            elif not self.closed:
                self._mark_closed(f"{type(err).__name__}: {err}")
        finally:
            self._mark_closed(self.close_reason or "closed")

    async def _pump(self, ws: AsyncWebSocketSession) -> None:
        while True:
            try:
                event = await ws.receive()
            except WebSocketDisconnect as e:
                self._mark_closed(
                    f"closed by the server (code {e.code}{f': {e.reason}' if e.reason else ''})"
                )
                return
            except HTTPXWSException as e:
                self._mark_closed(f"connection lost ({type(e).__name__})")
                return
            if isinstance(event, wsproto.events.TextMessage):
                data: str | bytes = event.data
            elif isinstance(event, wsproto.events.BytesMessage):
                data = bytes(event.data)
            else:
                continue
            self.bytes_received += len(data)
            if self.queue.empty():
                self._unread_bytes = 0
            for item in await self.handler(self, data):
                if isinstance(item, Closed):
                    self._mark_closed(item.reason)
                    return
                self.queue.put_nowait(item)
            if not self.queue.empty():
                self._unread_bytes += len(data)
                if 0 < self.max_unread_bytes < self._unread_bytes:
                    self._mark_closed(
                        f"closed by Vaelqairn: the server sent over {self.max_unread_bytes:,} bytes "
                        "that no exchange was waiting for"
                    )
                    return

    def _message_too_large(self) -> None:
        """Called in the receiving task: give the connection up."""
        self.too_large = True
        self._mark_closed(
            f"closed by Vaelqairn: the server sent one message of over {self.max_message_bytes:,} bytes"
        )
        self._stop.set()

    def _mark_closed(self, reason: str) -> None:
        if not self.closed:
            self.closed = True
            self.close_reason = reason
            self.queue.put_nowait(Closed(reason))

    async def send_text(self, text: str) -> None:
        if self.closed or self._ws is None:
            raise WsSendError(f"The WebSocket connection is closed ({self.close_reason or 'not open'})")
        try:
            await self._ws.send_text(text)
        except (HTTPXWSException, wsproto.utilities.LocalProtocolError) as e:
            self._mark_closed(f"connection lost ({type(e).__name__})")
            raise WsSendError(f"Sending on the WebSocket failed: {type(e).__name__}") from None

    def drain(self) -> list[Frame]:
        """Frames that arrived since the last exchange (not part of the next reply)."""
        out: list[Frame] = []
        while not self.queue.empty():
            item = self.queue.get_nowait()
            if isinstance(item, Closed):
                self.queue.put_nowait(item)
                break
            out.append(item)
        return out

    async def next(self, wait_s: float) -> Frame | Closed | None:
        """The next frame (or the close), or None after ``wait_s`` seconds without one."""
        try:
            return await asyncio.wait_for(self.queue.get(), max(wait_s, 0.0))
        except TimeoutError:
            return None

    async def close(self) -> None:
        self._stop.set()
        task = self._task
        if task is not None and not task.done():
            try:
                async with asyncio.timeout(_CLOSE_WAIT_S):
                    await asyncio.shield(task)
            except TimeoutError:  # the task catches everything else itself
                log.debug("A WebSocket task did not end in time; cancelling it")
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
        self._mark_closed(self.close_reason or "closed by Vaelqairn")
