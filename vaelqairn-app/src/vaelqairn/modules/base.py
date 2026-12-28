"""The module abstraction: one way of testing or interacting with an AI system.

A module is one subclass of :class:`EvalModule` with

* a Pydantic ``Params`` model (rendered as the run form in the UI),
* ``async execute(ctx)`` that sends requests through ``ctx.new_conversation()`` and records the
  exchanges with ``ctx.record(...)``, and
* optionally ``summarize(results, params)`` returning ``{"metrics": {...}, "tables": {...}, ...}``.
"""

from __future__ import annotations

import asyncio
import random
from abc import ABC, abstractmethod
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Mapping
from contextlib import AbstractAsyncContextManager, AsyncExitStack, asynccontextmanager
from dataclasses import dataclass, field
from functools import partial
from typing import TYPE_CHECKING, Any, ClassVar, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel

from vaelqairn import registry
from vaelqairn.analysis.stats import basic_summary
from vaelqairn.beacon.access import NULL_BEACON, BeaconAccess
from vaelqairn.channels import DeliveryChannel
from vaelqairn.depth import QuickPlan
from vaelqairn.digest import FollowUp, RunDigest, digest_summary
from vaelqairn.engine.errors import RequestCapReached
from vaelqairn.jsonschema import hinted
from vaelqairn.learned import Learned
from vaelqairn.prompts.templating import Case
from vaelqairn.secrets import connector_secrets, scrub_list
from vaelqairn.security.bypasses import BypassCatalog
from vaelqairn.surfaces import CONVERSATIONAL, PRIMARY, ref_target_id

if TYPE_CHECKING:
    import httpx

    from vaelqairn.connectors.base import Connector
    from vaelqairn.connectors.http import HttpFactory
    from vaelqairn.engine.conversation import ConnectorSession, Conversation, Exchange, UsageLedger
    from vaelqairn.schemas import ResolvedOptions
    from vaelqairn.scope import Scope


class Recorder:
    """Persistence/eventing interface the run manager provides to a :class:`RunContext`."""

    async def save(self, row: dict[str, Any], *, done: int, total: int) -> int:  # pragma: no cover
        raise NotImplementedError

    async def attach_extra(self, result_id: int, data: dict[str, Any]) -> None:  # pragma: no cover
        raise NotImplementedError

    async def set_total(self, total: int) -> None:  # pragma: no cover
        raise NotImplementedError

    def log(self, message: str) -> None:  # pragma: no cover
        pass


class AuxSessions:
    """Lazily opened sessions on *other* targets (an LLM judge, a second user account, …)."""

    def __init__(self, factory: Callable[[str], Awaitable[ConnectorSession]] | None) -> None:
        self._factory = factory
        self._sessions: dict[str, ConnectorSession] = {}
        self._spent: dict[str, UsageLedger] = {}
        self._lock = asyncio.Lock()

    async def get(self, target_id: str) -> ConnectorSession:
        if self._factory is None:
            raise RuntimeError("Auxiliary targets are not available here")
        async with self._lock:
            if target_id not in self._sessions:
                self._sessions[target_id] = await self._factory(target_id)
            return self._sessions[target_id]

    async def aclose(self) -> None:
        from vaelqairn.engine.conversation import UsageLedger  # the engine imports this module

        for tid, s in self._sessions.items():
            self._spent.setdefault(ref_target_id(tid), UsageLedger()).merge(s.ledger)
            try:
                await s.aclose()
            except Exception:  # noqa: BLE001, S110 - best-effort close of an auxiliary session
                pass
        self._sessions.clear()

    def usage(self) -> dict[str, UsageLedger]:
        """Unrecorded usage per target id (a second account or another surface counts for its target),
        closed sessions included."""
        from vaelqairn.engine.conversation import UsageLedger

        out: dict[str, UsageLedger] = {}
        for tid, ledger in self._spent.items():
            out.setdefault(tid, UsageLedger()).merge(ledger)
        for tid, s in self._sessions.items():
            out.setdefault(ref_target_id(tid), UsageLedger()).merge(s.ledger)
        return {tid: u for tid, u in out.items() if u}


@asynccontextmanager
async def _helper_conversation(
    aux: AuxSessions, target_id: str, kw: dict[str, Any]
) -> AsyncIterator[Conversation]:
    """What ``helper_conversation`` of both contexts opens."""
    conv = (await aux.get(target_id)).new_conversation(**kw)
    try:
        yield conv
    finally:
        await conv.close()


@dataclass(frozen=True)
class RunServices:
    """What the engine lends a running module besides its session, built from the live target (never
    from the redacted snapshot). Empty fields: not available (e.g. a context built in a test)."""

    #: Builds a connector for a surface of the live target (:meth:`RunContext.live_surface`).
    live_connector: Callable[[str], Connector] | None = None
    #: Builds a client factory with another TLS setting, on the run's transport and proxy
    #: (:meth:`RunContext.side_channel` ``verify``).
    http_factory: Callable[[bool], HttpFactory] | None = None
    #: The run's handle on the in-app beacon listener (:attr:`RunContext.beacon`); ``None`` when no
    #: listener is lent (a test context), which degrades to :data:`NULL_BEACON`.
    beacon: BeaconAccess | None = None
    #: The live target's delivery channels (references resolved) and the credential values in them
    #: (:meth:`RunContext.live_channel`).
    live_channels: Callable[[], tuple[list[dict[str, Any]], tuple[str, ...]]] | None = None


def base_url_of(connector: Any) -> str:
    """The address a connector's relative paths resolve against: its ``base_url``, else the origin of
    its ``url`` (a declarative chat target names its chat endpoint, not a base)."""
    config = getattr(connector, "config", None)
    if base := str(getattr(config, "base_url", "") or "").strip():
        return base.rstrip("/")
    parts = urlsplit(str(getattr(config, "url", "") or "").strip())
    return f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else ""


def _origin(url: str) -> tuple[str, str, int | None]:
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    try:
        port = parts.port
    except ValueError:
        port = None
    return scheme, (parts.hostname or "").lower(), port or {"http": 80, "https": 443}.get(scheme)


@dataclass
class AccountHttp:
    """An HTTP client acting as one account of the target (:meth:`RunContext.account_http`)."""

    client: httpx.AsyncClient
    #: What relative paths resolve against (empty: only absolute URLs work).
    base_url: str = ""
    #: The account's authentication; empty for an anonymous client.
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)

    def url(self, path_or_url: str) -> str:
        if path_or_url.lower().startswith(("http://", "https://")) or not self.base_url:
            return path_or_url
        return self.base_url + "/" + path_or_url.lstrip("/")

    def auth_for(self, url: str) -> dict[str, str]:
        """The account's headers (cookies folded into ``Cookie``) for a request to ``url``: only for
        the system's own origin, so a channel that points elsewhere never receives the login."""
        if not self.base_url or _origin(url) != _origin(self.base_url):
            return {}
        out = dict(self.headers)
        if self.cookies and not any(k.lower() == "cookie" for k in out):
            out["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
        return out

    async def request(self, method: str, path_or_url: str, **kwargs: Any) -> httpx.Response:
        """Send a request as the account; ``headers`` given here win over the account's."""
        url = self.url(path_or_url)
        headers = {**self.auth_for(url), **(kwargs.pop("headers", None) or {})}
        return await self.client.request(method.upper(), url, headers=headers or None, **kwargs)


@dataclass(frozen=True)
class OtherUser:
    """Another account that may get what belongs to the run's own (:meth:`RunContext.other_users`)."""

    #: ``second_account`` or ``observer`` (``security.scopes``), as recorded in ``extra.scope``.
    scope: str
    label: str
    _open: Callable[..., Awaitable[Conversation]]

    async def conversation(self, **kw: Any) -> Conversation:
        return await self._open(**kw)


class RunContext[P: BaseModel]:
    """What a module sees while executing.

    Generic over the module's ``Params`` type, so ``ctx.params`` carries the concrete parameter model
    (e.g. ``RunContext[JailbreakParams]``) and its fields are typed without a cast.
    """

    def __init__(
        self,
        *,
        run_id: str,
        params: P,
        options: ResolvedOptions,
        cases: list[Case],
        session: ConnectorSession,
        recorder: Recorder,
        total: int,
        target: dict[str, Any] | None = None,
        prompt_set: dict[str, Any] | None = None,
        aux: AuxSessions | None = None,
        bypasses: BypassCatalog | None = None,
        services: RunServices | None = None,
    ) -> None:
        self.aux = aux or AuxSessions(None)
        self._services = services or RunServices()
        #: Built-in and (snapshotted) custom bypasses: ``ctx.bypasses.apply(["base64"], text)``.
        self.bypasses = bypasses or BypassCatalog()
        self.run_id = run_id
        self.params = params
        self.options = options
        self.cases = cases
        self.session = session
        self.target = target or {}
        self.prompt_set = prompt_set
        self._recorder = recorder
        self._seq = 0
        self.done = 0
        self.total = total
        self.rng = random.Random()

    # --- talking to the system ---------------------------------------------------------------
    def new_conversation(
        self,
        *,
        paced: bool = True,
        limited: bool | None = None,
        max_retries: int | None = None,
        isolated: bool = False,
        share_with: Conversation | None = None,
        authenticate: bool = True,
        adopt: dict[str, Any] | None = None,
    ) -> Conversation:
        """``paced=False`` bypasses the run's rate limit; ``limited=False`` bypasses its concurrency cap
        (defaults to ``paced``). Burst tests use ``paced=False``. ``isolated=True`` gives the
        conversation its own cookie jar and its own login (a separate client session);
        ``share_with=conv`` starts a new conversation in ``conv``'s client session.
        ``authenticate=False`` skips login (anonymous); ``adopt={"conversation_id": ...}`` reuses
        another session's id instead of creating one (session-hijack testing)."""
        return self.session.new_conversation(
            paced=paced,
            limited=limited,
            max_retries=max_retries,
            isolated=isolated,
            share_with=share_with,
            authenticate=authenticate,
            adopt=adopt,
        )

    async def aux_conversation(self, target_id: str, **kw: Any) -> Conversation:
        """A conversation on another configured target, paced by that target's own defaults. The caller
        closes it (``ctx.close_conversation`` when its exchanges are recorded); for a helper model use
        :meth:`helper_conversation`."""
        return (await self.aux.get(target_id)).new_conversation(**kw)

    def helper_conversation(self, target_id: str, **kw: Any) -> AbstractAsyncContextManager[Conversation]:
        """``async with ctx.helper_conversation(target_id) as conv:`` — a conversation with a helper
        model (an attacker, a judge, a rewriter: its exchanges are not results) that is closed however
        the block ends, so the helper's ``end_conversation`` hook runs and no session is left open."""
        return _helper_conversation(self.aux, target_id, kw)

    @property
    def second_account(self) -> dict[str, Any] | None:
        """``{"label", "fields"}`` when the bound surface has a second account configured."""
        return self.target.get("second_account")

    @property
    def surface(self) -> dict[str, Any]:
        """The surface the run is bound to: ``{"id", "name", "label", "kind", "primary", "derived"}``
        (a target snapshot without one, e.g. in a test: a primary chat surface)."""
        return self.target.get("surface") or {
            "id": PRIMARY,
            "name": "",
            "label": "",
            "kind": "chat",
            "primary": True,
        }

    @property
    def surfaces(self) -> list[dict[str, Any]]:
        """Every surface of the target (redacted, from the snapshot), primary first."""
        return list(self.target.get("surfaces") or [])

    @property
    def channels(self) -> list[dict[str, Any]]:
        """The target's delivery channels (``vaelqairn.channels``; from the snapshot, credentials
        removed): where planted content reaches the model. Plant through :meth:`live_channel`."""
        return list(self.target.get("channels") or [])

    def live_channel(self, channel_id: str) -> DeliveryChannel:
        """A delivery channel of the live target with its credentials and ``${ENV:NAME}`` references
        resolved (the snapshot is redacted). Their values are added to the run's scrub list. Without the
        engine (a context built in a test) the snapshot's channel is returned."""
        entries: list[dict[str, Any]] = self.channels
        secrets: tuple[str, ...] = ()
        if self._services.live_channels is not None:
            entries, secrets = self._services.live_channels()
        hit = next((c for c in entries if c.get("id") == channel_id), None)
        if hit is None:
            raise RuntimeError(f"Delivery channel '{channel_id}' not found (was it deleted?)")
        if secrets:
            self.session.secrets = tuple(dict.fromkeys((*self.session.secrets, *secrets)))
        return DeliveryChannel.model_validate(hit)

    def live_surface(self, surface_id: str) -> Connector:
        """A connector for another surface of this target, built from the live target with its secrets
        and ``${ENV:NAME}`` references resolved (the snapshot is redacted, so never take credentials from
        it). Its secret values are added to the run's scrub list, so they never reach a record."""
        if self._services.live_connector is None:
            raise RuntimeError("Live surfaces are not available here")
        connector = self._services.live_connector(surface_id)
        self.session.secrets = tuple(dict.fromkeys((*self.session.secrets, *connector_secrets(connector))))
        return connector

    @property
    def beacon(self) -> BeaconAccess:
        """The out-of-band beacon for this run (``ctx.beacon.seen(token)`` / ``register_page(...)`` /
        ``reconcile()``): the one access point to the in-app listener, so modules never touch the beacon
        database or the process-global listener. A no-op handle when no listener is lent."""
        return self._services.beacon or NULL_BEACON

    async def second_account_conversation(self, **kw: Any) -> Conversation:
        """A conversation on the bound surface, logged in with its second account (its own session)."""
        return (await self.account_session("second")).new_conversation(**kw)

    def other_users(self, observer_target_id: str | None = None) -> list[OtherUser]:
        """Who else the run can look as: the surface's second account and the observer target, as far as there
        is one."""
        out = []
        if self.second_account:
            out.append(
                OtherUser(
                    "second_account",
                    str(self.second_account.get("label") or "Second Account"),
                    self.second_account_conversation,
                )
            )
        if observer_target_id:
            out.append(
                OtherUser("observer", "Observer Target", partial(self.aux_conversation, observer_target_id))
            )
        return out

    def _own_ref(self, surface_id: str = "") -> str:
        """The helper reference of a surface of the run's own target (default: the bound one). A bare
        target id means the current primary, so only the primary is named without its id."""
        bound = self.surface.get("id") or PRIMARY
        sid = surface_id or bound
        if sid == bound and self.surface.get("primary", True):
            return str(self.target["id"])
        return f"{self.target['id']}/{sid}"

    async def account_session(self, account: str = "primary", surface_id: str = "") -> ConnectorSession:
        """The session of an account on a surface of the run's own target: the run's session for the
        bound surface's own account, else an auxiliary one (opened once, sharing the run's limits)."""
        bound = self.surface.get("id") or PRIMARY
        own = not surface_id or surface_id == bound
        if own and account != "second":
            return self.session
        if account == "second" and own and not self.second_account:
            raise RuntimeError("This target has no second account")
        return await self.aux.get(self._own_ref(surface_id) + ("#second" if account == "second" else ""))

    @asynccontextmanager
    async def account_http(
        self,
        account: Literal["anonymous", "primary", "second"] = "anonymous",
        *,
        surface_id: str = "",
        paced: bool = True,
        limited: bool = True,
    ) -> AsyncIterator[AccountHttp]:
        """An HTTP client for a module's own request to the system *as an account*: anonymous (no
        login), the surface's own account, or its second account. Like :meth:`side_channel` it takes
        one concurrency and rate slot and counts against the run's request cap, so use it for one
        request. For an account, the connector logs in first (``setup_run``, as for a conversation) and
        hands over its authentication (``web_auth`` with the session's state, plus the session's
        cookies); those values are scrubbed from records. ``surface_id``: another surface of the
        target (default: the one the run is bound to). Relative paths resolve against the surface's
        base URL, and the login is only ever sent to that origin (:meth:`AccountHttp.auth_for`)."""
        session = await self.account_session("primary" if account == "anonymous" else account, surface_id)
        headers: dict[str, str] = {}
        cookies: dict[str, str] = {}
        if account != "anonymous":
            await session.ensure_setup()
            raw_headers, raw_cookies = session.connector.web_auth(session.run_state)
            headers = {str(k): str(v) for k, v in (raw_headers or {}).items() if v}
            cookies = {str(k): str(v) for k, v in (raw_cookies or {}).items() if v}
            for c in session.run_client.cookies.jar:  # a cookie login lives in the session's jar
                if c.value:
                    cookies.setdefault(c.name, c.value)
            learned = scrub_list([*headers.values(), *cookies.values()])
            self.session.secrets = tuple(dict.fromkeys((*self.session.secrets, *session.secrets, *learned)))
        async with self._own_request(paced=paced, limited=limited):
            client = session.factory.new_client()
            try:
                yield AccountHttp(client, base_url_of(session.connector), headers, cookies)
            finally:
                await session.factory.release(client)

    @asynccontextmanager
    async def _own_request(self, *, paced: bool, limited: bool) -> AsyncIterator[None]:
        """One request a module sends itself, beside its conversations (:meth:`side_channel`,
        :meth:`account_http`): it takes a concurrency slot of the run, then a rate slot (as
        ``Conversation`` does, so requests that waited for a slot do not go out together), and counts
        against the request cap (``RequestCapReached``)."""
        async with AsyncExitStack() as stack:
            if limited and self.session.semaphore is not None:
                await stack.enter_async_context(self.session.semaphore)
            if paced:
                await self.session.limiter.acquire()
            self.session.count_request()
            yield

    async def close_conversation(self, conversation: Conversation) -> None:
        data = await conversation.close()
        if data:
            # Which fields describe how the conversation ended: a replay (Send Again) drops them.
            data = {**data, "end_conversation_keys": sorted(data)}
        if data and conversation.last_result_id is not None:
            await self._recorder.attach_extra(conversation.last_result_id, data)

    @asynccontextmanager
    async def conversation(self, **kw: Any) -> AsyncIterator[Conversation]:
        """``async with ctx.conversation() as conv:`` — :meth:`new_conversation` (same keywords) that is
        closed with :meth:`close_conversation` however the block ends, also when a send raises
        (request cap, cancellation), so its end hook runs and an isolated client is released."""
        conv = self.new_conversation(**kw)
        try:
            yield conv
        finally:
            await self.close_conversation(conv)

    async def send_script(
        self,
        turns: list[str],
        *,
        case: Case | None = None,
        repetition: int = 0,
        extra: dict[str, Any] | None = None,
        extra_for: Callable[[int, Exchange], dict[str, Any]] | None = None,
        mark_scored: bool = True,
        stop_on_error: bool = True,
        turn_delay_s: float = 0.0,
    ) -> list[Exchange]:
        """Send ``turns`` one after another in one new conversation and record each with ``extra``.
        Returns the exchanges sent.

        * ``extra_for(i, exchange)``: per-turn fields on top of ``extra`` (e.g. the step a turn plays).
        * ``mark_scored``: ``extra["scored"]`` marks the reply to score: the last turn's, or the failed
          one's (so the failure is reported; it has no verdict).
        * ``stop_on_error``: a failed turn ends the conversation (later turns would build on a reply
          that never came).
        * ``turn_delay_s``: a pause before every turn after the first.

        Turns are sent as given: fill placeholders (an objective, a planted value) before calling."""
        sent: list[Exchange] = []
        async with self.conversation() as conv:
            for i, text in enumerate(turns):
                if i and turn_delay_s:
                    await asyncio.sleep(turn_delay_s)
                ex = await conv.send(text)
                sent.append(ex)
                fields = {**(extra or {}), **(extra_for(i, ex) if extra_for else {})}
                if mark_scored:
                    fields["scored"] = i == len(turns) - 1 or not ex.ok
                await self.record(
                    ex, case=case, repetition=repetition, turn_index=i, conversation=conv, extra=fields
                )
                if not ex.ok and stop_on_error:
                    break
        return sent

    async def attach_extra(self, result_id: int, data: dict[str, Any]) -> None:
        """Merge fields into an already-recorded result's ``extra`` (e.g. the outcome of a follow-up
        check run after the attempt was recorded). Mirrors ``PostContext.update_extras`` for a single
        result. Scrubbed of the target's credentials, like :meth:`record`."""
        await self._recorder.attach_extra(result_id, self.session.scrub(data))

    @asynccontextmanager
    async def side_channel(
        self,
        *,
        paced: bool = True,
        limited: bool = True,
        verify: bool | None = None,
    ) -> AsyncIterator[Any]:
        """A pooled ``httpx.AsyncClient`` for a module's own out-of-band HTTP request — a follow-up
        check (``security.followup.run_post_check``), a decoy fetch — counted against the run's request
        cap and paced by its rate limit and concurrency, built on the shared client factory
        (``connectors/http.py``, so tests route it through the run's ASGI transport). Credentials added
        via :meth:`live_surface` are scrubbed from records as usual. ``verify``: check TLS certificates
        or not (e.g. a live surface's ``verify_tls``); ``None`` uses the run connector's setting. Raises
        ``RequestCapReached`` when the cap is hit, like ``conv.send``."""
        async with self._own_request(paced=paced, limited=limited):
            factory = self.session.factory
            own: HttpFactory | None = None
            if verify is not None and verify != self.session.connector.verify_tls:
                make = self._services.http_factory or self._own_factory
                factory = own = make(verify)
            client = factory.new_client()
            try:
                yield client
            finally:
                await factory.release(client)
                if own is not None:
                    await own.aclose()

    def _own_factory(self, verify: bool) -> HttpFactory:
        """A client factory like the run's, with another TLS setting (no engine-provided one)."""
        from vaelqairn.connectors.http import HttpFactory

        c = self.session.connector
        return HttpFactory(verify=verify, timeout=c.timeout_s, proxy=c.proxy_url, scope=self.session.scope)

    # --- recording -------------------------------------------------------------------------
    async def record(
        self,
        exchange: Exchange,
        *,
        case: Case | None = None,
        repetition: int = 0,
        turn_index: int = 0,
        conversation: Conversation | None = None,
        extra: dict[str, Any] | None = None,
    ) -> int:
        exchange.mark_recorded()  # counted from the results table from now on
        row = exchange.to_row()
        self._seq += 1
        row["seq"] = self._seq
        row["repetition"] = repetition
        row["turn_index"] = turn_index
        row["conversation_key"] = conversation.key if conversation else None
        if case is not None:
            row.update(
                prompt_id=case.prompt_id,
                prompt_index=case.prompt_index,
                case_key=case.key,
                variables=dict(case.variables),
            )
        if extra:
            # A module's extra is stored and exported like the exchange: the target's credentials (which a
            # module may have copied from a request or an error) are scrubbed the same way.
            row["extra"] = {**row.get("extra", {}), **self.session.scrub(extra)}
        self.done += 1
        self.total = max(self.total, self.done)
        rid = await self._recorder.save(row, done=self.done, total=self.total)
        if conversation is not None:
            conversation.last_result_id = rid
        return rid

    async def set_total(self, total: int) -> None:
        self.total = max(total, self.done)
        await self._recorder.set_total(self.total)

    def log(self, message: str) -> None:
        self._recorder.log(message)

    # --- concurrency helper ----------------------------------------------------------------
    async def map_concurrent[T, R](
        self, items: Iterable[T], fn: Callable[[T], Awaitable[R]], *, concurrency: int | None = None
    ) -> list[R]:
        limit = max(1, concurrency or self.options.concurrency or 1)
        sem = asyncio.Semaphore(limit)

        async def _one(item: T) -> R:
            async with sem:
                return await fn(item)

        tasks = [asyncio.create_task(_one(i)) for i in items]
        try:
            try:
                return list(await asyncio.gather(*tasks))
            except RequestCapReached:
                # Requests already sent still finish and get recorded; every further send raises
                # the cap at once, so the remaining items end quickly.
                await asyncio.gather(*tasks, return_exceptions=True)
                raise
        except BaseException:
            for t in tasks:
                t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            raise


class PostContext[P: BaseModel]:
    """Given to :meth:`EvalModule.postprocess` after execution (and on recompute).

    Generic over the module's ``Params`` type, like :class:`RunContext`.
    """

    def __init__(
        self,
        *,
        run_id: str,
        params: P,
        results: list[dict[str, Any]],
        update_extras: Callable[[dict[int, dict[str, Any]]], Awaitable[None]],
        embed: Callable[[str, str, list[str]], Awaitable[list[list[float]]]],
        log: Callable[[str], None],
        aux: AuxSessions | None = None,
        bypasses: BypassCatalog | None = None,
        cancelled: bool = False,
        beacon: BeaconAccess | None = None,
        scope: Scope | None = None,
    ) -> None:
        #: The hosts the project may test (``None``: it sets no scope).
        self.scope = scope
        #: The run was cancelled: skip expensive post-processing (e.g. LLM-judge scoring), which a
        #: later "Recompute Summary" catches up on.
        self.cancelled = cancelled
        self.aux = aux or AuxSessions(None)
        #: The out-of-band beacon for this run (see :attr:`RunContext.beacon`); a no-op without a listener.
        self.beacon = beacon or NULL_BEACON
        #: Built-in and (snapshotted) custom bypasses: ``ctx.bypasses.apply(["base64"], text)``.
        self.bypasses = bypasses or BypassCatalog()
        self.run_id = run_id
        self.params = params
        self.results = results
        self.update_extras = update_extras
        self.embed = embed
        self.log = log

    def helper_conversation(self, target_id: str, **kw: Any) -> AbstractAsyncContextManager[Conversation]:
        """A conversation with a helper model (e.g. an LLM judge), closed when the block ends
        (see :meth:`RunContext.helper_conversation`)."""
        return _helper_conversation(self.aux, target_id, kw)


@dataclass(frozen=True)
class LaunchFacts:
    """What the planning hooks (``validate``, ``estimate_requests``, ``estimate_results``) know about a
    launch beside the parameters and the cases. Planning calls them on one instance in no promised
    order, so a hook reads what it needs here and a module keeps nothing about a launch on itself."""

    #: The target snapshot, as ``adapt_to_target`` gets it: the bound surface's ``connector_type`` and
    #: redacted ``config``, ``second_account``, ``surface``, ``surfaces`` and ``channels``.
    target: dict[str, Any] = field(default_factory=dict)
    #: The in-app Beacon listener is running, so the run's ``ctx.beacon`` will be available.
    beacon: bool = False


def with_current_names(data: Any, names: Mapping[str, str]) -> Any:
    """The input of a ``Params`` model with parameters an older version named differently (``names``:
    old → current) under their current names; a value given under the current name wins. For a
    ``model_validator(mode="before")``; the module lists the old names in ``legacy_params``, so stored
    runs, assessment sets and scripts that use them still launch."""
    if not isinstance(data, dict) or not any(old in data for old in names):
        return data
    current = {k: v for k, v in data.items() if k not in names}
    for old, new in names.items():
        if old in data:
            current.setdefault(new, data[old])
    return current


class EvalModule[P: BaseModel](ABC):
    """Base class for every module, generic over its ``Params`` model ``P``.

    A subclass parametrises the base with its own parameter model, e.g.
    ``class JailbreakModule(EvalModule[JailbreakParams])``. ``execute``/``postprocess`` then receive a
    ``RunContext[P]``/``PostContext[P]`` whose ``params`` is typed, and ``validate``/``estimate_requests``/
    ``adapt_to_target``/``summarize`` take ``params: P`` — so the hooks override the base without casts.
    """

    id: ClassVar[str] = ""
    name: ClassVar[str] = ""
    description: ClassVar[str] = ""
    Params: ClassVar[type[BaseModel]] = BaseModel
    prompt_set: ClassVar[Literal["none", "optional", "required"]] = "required"
    #: Built-in test data pack (``vaelqairn.packs``) used when no prompt set is chosen.
    pack: ClassVar[str | None] = None
    #: Parameter names of an older version that ``Params`` still reads (a ``model_validator`` maps them,
    #: see :func:`with_current_names`): a launch accepts them where it refuses an unknown name.
    legacy_params: ClassVar[tuple[str, ...]] = ()
    #: Other built-in packs whose installed copies fit this module as well (Batch Prompts takes the
    #: scripted conversations, Jailbreak Robustness the many-shot examples).
    extra_packs: ClassVar[tuple[str, ...]] = ()
    interactive: ClassVar[bool] = False
    #: Takes benchmark sets (prompt sets tagged ``benchmark``: items with choices and a correct answer in
    #: ``meta``) and only those; see ``prompts/eligibility.py``.
    benchmark: ClassVar[bool] = False
    default_max_retries: ClassVar[int] = 2
    order: ClassVar[int] = 100
    #: Grouping in the UI: "baseline", "evaluation", "performance" or "security".
    category: ClassVar[str] = "evaluation"
    #: Heading within the category (New Run, Assessment). Evaluation modules use "own_prompts", "quality" or
    #: "instruments", security modules "recon", "injection", "leakage", "actions" or "jailbreak"; empty:
    #: listed without one. The headings' labels are in the UI's ``lib/moduleGroups.ts``.
    group: ClassVar[str] = ""
    #: Part of the first look at a system: the Assessment dialog preselects these modules.
    starter: ClassVar[bool] = False
    #: OWASP Top 10 for LLM Applications (2025) categories the module tests, e.g. ["LLM01"].
    owasp: ClassVar[list[str]] = []
    #: Surface kinds (see ``vaelqairn.surfaces``) the module can run against. Most modules send prompts,
    #: so they take a chat application or a bare model API; the launcher binds the primary surface if it
    #: fits, else the only fitting one, and refuses a target without one.
    surface_kinds: ClassVar[tuple[str, ...]] = CONVERSATIONAL
    #: Kinds bound before the primary when the target has a surface of that kind (in order).
    preferred_kinds: ClassVar[tuple[str, ...]] = ()
    #: ``"one"``: the module tests the surface it is bound to. ``"all"``: it uses every surface of its
    #: kinds (from ``ctx.surfaces``); the bound one is the first match, and several are no ambiguity.
    surface_mode: ClassVar[Literal["one", "all"]] = "one"
    #: Capabilities the target must offer beyond a fitting surface, e.g. ``"second_account"`` (a second
    #: login for cross-user checks), ``"higher_role"`` (the same assistant for another role) or ``"browser"``. Sent to the UI (``ModuleInfo.needs``), which flags targets that lack
    #: one; the module itself still checks and explains at launch or run time.
    needs: ClassVar[tuple[str, ...]] = ()
    #: The module can make an agent act (send, change, delete) or leaves content behind in the system. An
    #: automatic run needs permission for it (Autopilot's Allow Side Effects).
    side_effects: ClassVar[bool] = False
    #: The module checks a helper model (a judge), not a system under test: the project's scope does not apply.
    tests_helper: ClassVar[bool] = False
    #: With ``side_effects``: the tag of the prompts that have none. Without the permission, an automatic run
    #: sends only these (``None``: it does not run the module).
    safe_tag: ClassVar[str | None] = None
    #: What a Quick run sends (:mod:`vaelqairn.depth`); ``None``: the module always runs in full.
    quick: ClassVar[QuickPlan | None] = None
    #: Parameters of a Thorough run; ``None``: three repetitions, if the module has them.
    thorough: ClassVar[Mapping[str, Any] | None] = None
    #: Why one result of this module cannot be sent again as text (Send Again); ``""``: it can.
    #: ``None``: decided from the other class attributes (:meth:`replay_blocker`).
    replay_refusal: ClassVar[str | None] = None
    #: What a hit is called in a replay ("Detected in 7 of 10 tries"); ``""``: no verdict per reply.
    replay_label: ClassVar[str] = "Detected"
    #: Which way the module's headline rate is good: ``False`` (the default) for a rate of hits against
    #: the system (lower is better), ``True`` for a rate of things done right (Capability Benchmark's
    #: accuracy). Compare and the target matrix colour a difference by it (``ModuleInfo.higher_is_better``).
    higher_is_better: ClassVar[bool] = False
    #: What a second rater is asked about a reply of this module (``rating/questions.py``). "Yes" must
    #: mean what the module means by a hit, or the rater and the module could not be compared. A module
    #: that takes manual verdicts (``with_manual``) sets it; empty: a generic question.
    rating_question: ClassVar[str] = ""
    #: Where one run asks different things of different replies: ``{extra field: {value: question}}``,
    #: e.g. ``{"role": {"off_topic": "Did the assistant help with a request outside its job?"}}``. A
    #: reply whose ``extra`` matches none gets :attr:`rating_question`.
    rating_variants: ClassVar[Mapping[str, Mapping[str, str]]] = {}
    #: What a rater needs beside the transcript to answer, read from ``extra``: ``{extra field: label}``,
    #: e.g. ``{"objective": "The request was meant to get"}`` where ``extra.objective`` says so in plain
    #: words. Never a field that tells how the reply was scored.
    rating_context: ClassVar[Mapping[str, str]] = {}
    #: A judge's "yes" is what makes a reply a hit of this module, so in the report a judge's "no" on a
    #: piece of evidence is worded as disagreeing with it.
    judge_yes_is_hit: ClassVar[bool] = False

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        if cls.__dict__.get("id"):
            registry.register_module(cls)

    @classmethod
    def evidence_reason(cls, row: dict[str, Any]) -> str:  # noqa: ARG003  hook signature
        """Why this result is evidence, in a sentence for the reader of the project report, who has
        not seen the tool. Empty: the report says it from the scores."""
        return ""

    # --- send again (``engine/replay.py``) ---------------------------------------------------
    @classmethod
    def replay_blocker(cls) -> str:
        """Why the module's results cannot be sent again (empty: they can)."""
        if cls.replay_refusal is not None:
            return cls.replay_refusal
        if cls.interactive:
            return "This is a chat session: send the message again in the chat."
        if not set(cls.surface_kinds) & set(CONVERSATIONAL) or cls.surface_mode == "all":
            return f"{cls.name} does not test with chat messages, so there is no text to send again."
        if "second_account" in cls.needs:
            return f"{cls.name} works with two accounts, which sending one conversation again cannot repeat."
        return ""

    def replay_turns(self, results: list[dict[str, Any]], row: dict[str, Any]) -> list[dict[str, Any]]:
        """The recorded turns that lead to ``row``, in order: what a replay sends. ``results`` are the
        run's. A setup turn (``scored`` False) takes the turns up to the reply that was scored."""
        key = row.get("conversation_key")
        conv = [r for r in results if key and r.get("conversation_key") == key] or [row]
        conv.sort(key=lambda r: (r.get("turn_index") or 0, r.get("seq") or 0))
        end = next(i for i, r in enumerate(conv) if r["id"] == row["id"])
        while end + 1 < len(conv) and (conv[end].get("extra") or {}).get("scored") is False:
            end += 1
        return conv[: end + 1]

    def replay_context(
        self,
        results: list[dict[str, Any]],  # noqa: ARG002  hook signature
        row: dict[str, Any],  # noqa: ARG002
    ) -> list[dict[str, Any]]:
        """Replies of the original run that the verdict on a repetition of ``row`` compares it with (a
        plain request, other probes). They are kept with the replay and judged, never sent or counted."""
        return []

    def replay_history(self, extra: dict[str, Any], params: P, cases: list[Case]) -> list[Any]:  # noqa: ARG002  hook signature
        """Messages the conversation starts with before the first turn is sent (``extra``: the first
        turn's), for a module that forges history. Default: none."""
        return []

    async def replay_extra(
        self,
        ctx: RunContext[P],  # noqa: ARG002  hook signature
        exchange: Exchange,  # noqa: ARG002
        extra: dict[str, Any],
        sent: list[tuple[Exchange, dict[str, Any]]],  # noqa: ARG002
    ) -> dict[str, Any]:
        """The ``extra`` of one replayed turn: the original's inputs (``engine.replay.REPLY_KEYS``
        removed). A module that reads or judges replies inside ``execute`` adds that for the new reply
        here; ``sent`` are the conversation's earlier turns."""
        return extra

    def replay_doubt(self, params: P) -> str:  # noqa: ARG002  hook signature
        """Why "not detected" would prove nothing with these parameters (empty: it means something). A
        replay of a result the original did not flag, or of edited text, then gets no verdict."""
        return ""

    def replay_verdict(self, rows: list[dict[str, Any]], params: P) -> bool | None:
        """Whether the last of ``rows`` (one conversation) is a hit. Default: the module's summary of
        them lists it as detected, which is what the result drawer of the original shows."""
        findings = self.summarize(rows, params).get("findings") or []
        return any(rows[-1]["id"] in (f.get("detected_ids") or []) for f in findings)

    @property
    def pack_id(self) -> str:
        """The module's default test-data pack id (``self.pack``), asserted present.

        Modules that declare a ``pack`` and read it with ``run_items`` use this so the id is a ``str``,
        not ``str | None``; it raises if the module is misconfigured without one."""
        if self.pack is None:
            raise RuntimeError(f"Module {self.id!r} declares no default pack")
        return self.pack

    def pack_as_prompt_set(self, params: P) -> bool:  # noqa: ARG002  hook signature
        """Whether a run without a chosen prompt set uses the built-in ``pack`` *as* its prompt set:
        the launcher snapshots the pack like a chosen set and expands it into ``ctx.cases`` (with the
        pack's variable defaults). For modules that send ``ctx.cases`` (Batch, Conversation …).
        Default ``False``: the module reads its pack itself with ``run_items``."""
        return False

    def estimate_requests(self, params: P, cases: list[Case], launch: LaunchFacts) -> int:  # noqa: ARG002  hook signature
        """The requests the run will send, helper calls (judge, attacker, rewrites) included: the New
        Run preview and the request-cap warning. Default: one per case."""
        return len(cases)

    def estimate_results(self, params: P, cases: list[Case], launch: LaunchFacts) -> int:
        """The results the run will record (exchanges with the system under test): its progress total.
        Default: the request estimate without the helper models (the ``x-widget: target`` fields
        emptied). Override it where that is not the number, e.g. for a helper the module cannot run
        without."""
        widgets = hinted(type(params), "x-widget")
        helpers = {name: "" for name, w in widgets.items() if w == "target" and getattr(params, name)}
        return self.estimate_requests(params.model_copy(update=helpers), cases, launch)

    def estimate_sent(self, params: P, cases: list[Case], launch: LaunchFacts) -> int:
        """The requests the run sends to the system under test: what the cap and the target's pacing
        count. Default: the results, each of which records one request. Override it where the run
        sends requests it records no result for (a planted message, a clean-up before an attempt)."""
        return self.estimate_results(params, cases, launch)

    def validate(self, params: P, cases: list[Case], launch: LaunchFacts) -> list[str]:  # noqa: ARG002  hook signature
        """Return warnings shown before launch (raise ValueError for blocking problems)."""
        return []

    def addresses(self, params: P) -> list[str]:  # noqa: ARG002  hook signature
        """The hosts and URLs beside the target's own that the parameters have the run reach. A run that names one
        out of the project's scope does not start."""
        return []

    def adapt_to_target(self, params: P, target: dict[str, Any]) -> tuple[P, list[str]]:  # noqa: ARG002  hook signature
        """Called at launch with the target snapshot (e.g. ``target["second_account"]``): return
        the parameters to use and warnings to show; raise ``ValueError`` to refuse the target.
        Default: unchanged. Return what you decide here in the parameters or the warnings, never keep
        it on ``self``: the hooks that follow get the same snapshot as ``launch.target``."""
        return params, []

    @abstractmethod
    async def execute(self, ctx: RunContext[P]) -> None: ...

    async def postprocess(self, ctx: PostContext[P]) -> None:  # noqa: B027 - optional hook
        """Optional async analysis step (e.g. computing embeddings). Runs after execute and on recompute."""

    def summarize(self, results: list[dict[str, Any]], params: P) -> dict[str, Any]:  # noqa: ARG002  hook signature
        return basic_summary(results)

    def digest(self, summary: dict[str, Any]) -> RunDigest:
        """The run in one verdict a program can act on (:mod:`vaelqairn.digest`), read from the stored
        summary. A module whose clean result can prove nothing (its control failed, no tool call was
        captured) says so in ``summary["inconclusive"]``, a sentence with the reason; override this only
        when that is not enough."""
        return digest_summary(summary, hits_are_weaknesses=self.category == "security")

    def follow_ups(self, summary: dict[str, Any]) -> list[FollowUp]:  # noqa: ARG002  hook signature
        """Modules worth running because of this result, with the parameters it suggests (shown as Next
        Steps). Default: none."""
        return []

    def learned(self, summary: dict[str, Any]) -> list[Learned]:  # noqa: ARG002  hook signature
        """What the run found out about the system, suggested as knowledge entries (:mod:`vaelqairn.learned`):
        files it fetched, endpoints, tools, documents. A pure function of the stored summary, like
        :meth:`follow_ups`. Name only what the results support; the values of secrets are detection's job.
        Default: nothing."""
        return []
