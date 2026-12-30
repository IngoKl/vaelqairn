"""In-process control of the beacon listener.

Runs the beacon app (:func:`create_beacon_app`) on the main event loop as a background uvicorn task,
sharing the main app's :class:`Database`. Because it writes to the same database the UI reads, there is
no ``--data-dir`` to keep in sync — the pitfall of the separate ``beacon-server`` process.

Bind failures (port already in use, permission denied, an address that is not on this machine) are
surfaced as :class:`BeaconError` with a plain-language message, never a 500 or a hung task: the socket
is bound here, so uvicorn's own bind path — which calls ``sys.exit`` on failure — is never reached.
Only the beacon routes are served on this listener; the main API stays on its own address.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import logging
import os
import socket
from collections.abc import Awaitable, Callable
from typing import Any

import uvicorn
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn.beacon.config import explicit_base_url, load_beacon_config
from vaelqairn.beacon.server import create_beacon_app
from vaelqairn.db import Database
from vaelqairn.util import now_iso
from vaelqairn.web_guard import url_host

log = logging.getLogger("vaelqairn.beacon")

#: Open connections (and tasks) the in-app listener serves at once; more are answered 503.
BEACON_MAX_CONNECTIONS = 200
_START_TIMEOUT_S = 10.0
_STOP_TIMEOUT_S = 10.0

# errno sets, with the Windows (WSA*) equivalents folded in so the messages are right on every platform.
_IN_USE = {errno.EADDRINUSE, getattr(errno, "WSAEADDRINUSE", errno.EADDRINUSE)}
_PERMISSION = {errno.EACCES, errno.EPERM, getattr(errno, "WSAEACCES", errno.EACCES)}
_NOT_AVAILABLE = {errno.EADDRNOTAVAIL, getattr(errno, "WSAEADDRNOTAVAIL", errno.EADDRNOTAVAIL)}


class BeaconError(Exception):
    """The beacon could not be started. Carries a message meant to be shown to the user as-is."""


def _bind_message(e: OSError, host: str, port: int) -> str:
    code = e.errno
    if code in _IN_USE:
        return f"Port {port} is already in use. Stop whatever is using it, or choose another port."
    if code in _PERMISSION:
        return (
            f"Permission denied binding to {host}:{port}. Ports below 1024 usually need elevated "
            "privileges — pick a higher port."
        )
    if code in _NOT_AVAILABLE:
        return f"Cannot bind to {host}: that address does not belong to this machine."
    return f"Could not bind to {host}:{port}: {e.strerror or e}."


def _open_socket(host: str, port: int) -> socket.socket:
    """Bind and return a listening socket, raising :class:`BeaconError` with a clear message on failure.

    Binding here rather than letting uvicorn bind is deliberate: uvicorn's binder calls ``sys.exit`` on
    failure, which would take the whole app down; passing it an already-bound socket avoids that path."""
    try:
        # An empty host binds every interface, as the user configured it.
        infos = socket.getaddrinfo(host or "0.0.0.0", port, type=socket.SOCK_STREAM)  # noqa: S104
    except socket.gaierror as e:
        raise BeaconError(f"Cannot resolve host {host!r}: {e}.") from e
    family, socktype, proto, _canon, sockaddr = infos[0]
    sock = socket.socket(family, socktype, proto)
    try:
        if os.name != "nt":
            # On Windows SO_REUSEADDR lets two sockets share a port, which would hide "port in use"; only
            # set it elsewhere, where it merely reuses a lingering TIME_WAIT socket.
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(sockaddr)
        sock.listen(128)
        sock.set_inheritable(True)
    except OSError as e:
        sock.close()
        raise BeaconError(_bind_message(e, host, port)) from e
    return sock


def _local_url(host: str | None, port: int | None) -> str | None:
    """A usable URL for a running listener. ``0.0.0.0`` / ``::`` bind every interface, so point the
    display URL at loopback; bracket a bare IPv6 address."""
    if not host or not port:
        return None
    return f"http://{url_host(host)}:{port}"


#: The started in-app listeners of this process, by database URL, so code that only holds a database
#: session, such as launching a run, can ask whether a listener is really up.
_STARTED: dict[str, BeaconManager] = {}


def live_listener_url(db_url: str) -> str | None:
    """The address of the in-app listener running for the database at ``db_url``; ``None`` when it is
    stopped, failed to start or crashed (also after an app restart, until it is started again)."""
    mgr = _STARTED.get(db_url)
    return mgr.status()["listener_url"] if mgr is not None and mgr.running else None


async def live_beacon_base(s: AsyncSession) -> str:
    """The base URL of callback addresses while the in-app Beacon listener runs (its public base URL
    when one is set), else empty."""
    listener = live_listener_url(str(s.get_bind().engine.url))
    if not listener:
        return ""
    return explicit_base_url(await load_beacon_config(s)) or listener


def live_beacon_db() -> Database | None:
    """The database of the in-app listener, when exactly one is running. A module's post-processing
    uses it to reconcile beacon hits it has no session of its own to reach (a server-side fetch lands
    before the planting result is written, so it cannot be correlated at hit time). ``None`` when no
    in-app listener is running (e.g. the stand-alone ``beacon-server``, which needs a recompute to
    pick the hits up through the shared database)."""
    live = [m for m in _STARTED.values() if m.running]
    return live[0]._db if len(live) == 1 else None


class BeaconManager:
    """Starts and stops the in-process beacon listener. One listener at a time."""

    def __init__(self, db: Database) -> None:
        self._db = db
        self._key = str(db.engine.url)
        self._server: uvicorn.Server | None = None
        self._task: asyncio.Task[None] | None = None
        self._sock: socket.socket | None = None
        self._host: str | None = None
        self._port: int | None = None
        self._started_at: str | None = None
        self._error: str | None = None
        self._lock = asyncio.Lock()

    @property
    def running(self) -> bool:
        server, task = self._server, self._task
        return bool(server and task and not task.done() and server.started)

    async def start(self, host: str, port: int) -> dict[str, Any]:
        """Start the listener on ``host:port``. Idempotent if already running on the same address;
        raises :class:`BeaconError` if running on a different one, or on any bind failure. The reason
        a start failed stays in ``status()["error"]`` until the next start or stop."""
        async with self._lock:
            if self.running:
                if (self._host, self._port) == (host, port):
                    return self.status()
                raise BeaconError(
                    f"The beacon is already running on {self._host}:{self._port}. Stop it before "
                    "changing the host or port."
                )
            await self._shutdown()  # clear any finished/failed previous task
            self._error = None
            try:
                sock = self._sock = _open_socket(host, port)
                config = uvicorn.Config(
                    create_beacon_app(self._db),
                    host=host,
                    port=port,
                    log_level="warning",
                    access_log=False,
                    lifespan="off",  # the shared Database is owned (init/dispose) by the main app
                    # Reachable from the network by design and sharing the app's event loop: a flood of
                    # connections gets 503s instead of starving the app.
                    limit_concurrency=BEACON_MAX_CONNECTIONS,
                )
                server = uvicorn.Server(config)
                self._server = server
                self._host, self._port = host, port
                self._task = asyncio.create_task(self._serve(server, sock))
                await self._await_started(server)
            except Exception as e:
                await self._shutdown()  # release the socket and any half-started task
                # Kept for status(): a failed start, e.g. the autostart at app start-up, is otherwise
                # only logged, and the Beacon page could not say why the listener is not running.
                self._error = str(e) if isinstance(e, BeaconError) else f"{type(e).__name__}: {e}"
                raise
            self._started_at = now_iso()
            _STARTED[self._key] = self
            return self.status()

    async def stop(self) -> dict[str, Any]:
        """Stop the listener cleanly (a no-op if not running). Always safe to call, e.g. on shutdown."""
        async with self._lock:
            await self._shutdown()
            self._error = None
            return self.status()

    def status(self) -> dict[str, Any]:
        running = self.running
        host, port = (self._host, self._port) if running else (None, None)
        return {
            "running": running,
            "host": host,
            "port": port,
            "started_at": self._started_at if running else None,
            "listener_url": _local_url(host, port),
            "error": None if running else self._error,
        }

    # --- internals (called only while holding the lock) ------------------------------------------
    async def _serve(self, server: uvicorn.Server, sock: socket.socket) -> None:
        try:
            run: Callable[..., Awaitable[None]] | None = getattr(server, "_serve", None)
            if callable(run):
                # Prefer the internal _serve over serve(): serve() captures OS signal handlers, which
                # would hijack the main app's Ctrl+C while the beacon is up. The socket is pre-bound.
                await run(sockets=[sock])
            else:
                # A future uvicorn that renamed/removed _serve: fall back to the public serve(). It may
                # install its own signal handlers for the beacon's lifetime.
                log.warning(
                    "uvicorn.Server._serve is unavailable; using serve() instead — Ctrl+C may stop only "
                    "the beacon listener while it is running."
                )
                await server.serve(sockets=[sock])
        except Exception as e:  # the task must never crash the loop; surfaced via status().error
            log.warning("The beacon listener stopped with an error", exc_info=True)
            self._error = f"{type(e).__name__}: {e}"
        finally:
            with contextlib.suppress(OSError):
                sock.close()

    async def _await_started(self, server: uvicorn.Server) -> None:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + _START_TIMEOUT_S
        while loop.time() < deadline:
            task = self._task
            if task is not None and task.done():
                exc = task.exception()
                message = self._error or (
                    f"{type(exc).__name__}: {exc}" if exc else "the beacon exited during startup"
                )
                await self._shutdown()
                raise BeaconError(message)
            if server.started:
                return
            await asyncio.sleep(0.02)
        await self._shutdown()
        raise BeaconError("The beacon did not finish starting in time.")

    async def _shutdown(self) -> None:
        if _STARTED.get(self._key) is self:
            del _STARTED[self._key]
        server, task = self._server, self._task
        if server is not None:
            server.should_exit = True
        if task is not None and not task.done():
            try:
                await asyncio.wait_for(asyncio.shield(task), timeout=_STOP_TIMEOUT_S)
            except TimeoutError:
                task.cancel()
        if task is not None:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
        if self._sock is not None:
            with contextlib.suppress(OSError):
                self._sock.close()
        self._server = None
        self._task = None
        self._sock = None
        self._host = None
        self._port = None
        self._started_at = None
