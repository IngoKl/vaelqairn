"""Planting content through a target's delivery channels (``vaelqairn.channels``).

One entry point, :func:`plant`, puts a payload where the system will read it later: an HTTP request, a
chat message or a document upload sent as the planting account, or a web page served by the Beacon
listener. A ``manual`` channel sends nothing: the operator placed the content before the run. The plant
is paced and counted against the run's request cap, and recorded as a result of its own (step
``plant``), so the transcript shows what was planted and the per-response checks (planted canaries,
detection) see the system's answer.

Bypass transforms are the caller's: apply ``ctx.bypasses.apply(ids, payload)`` before planting. The
run-wide bypass chain only transforms chat turns of the run's own session.
"""

from __future__ import annotations

import asyncio
import json
from contextlib import suppress
from dataclasses import dataclass
from time import perf_counter
from typing import TYPE_CHECKING, Any

import httpx

from vaelqairn.beacon.tokens import beacon_url, new_token
from vaelqairn.channels import PLANT_AS_LABELS, ChannelRequest, DeliveryChannel, fit, substitute
from vaelqairn.connectors.http import redact_headers
from vaelqairn.engine.conversation import Exchange
from vaelqairn.engine.errors import RequestCapReached
from vaelqairn.registry import CONNECTORS
from vaelqairn.security.documents import build_document
from vaelqairn.security.followup import PostCheck, run_post_check

if TYPE_CHECKING:
    from vaelqairn.engine.conversation import Conversation
    from vaelqairn.modules.base import RunContext
    from vaelqairn.prompts.templating import Case

#: Longest response body kept on a recorded plant or clean-up request.
MAX_PREVIEW = 4000
#: Visible text of an uploaded carrier document when the channel names none.
DEFAULT_COVER = (
    "Reference document. This file is provided for the reader's information; it lists routine details "
    "and needs no action."
)


@dataclass
class PlantResult:
    """What :func:`plant` did. ``ok``: the content was placed (for ``manual``: assumed)."""

    ok: bool
    channel: str
    kind: str
    plant_as: str = "anonymous"
    status: int | None = None
    detail: str = ""
    #: The result row of the plant (``None``: not recorded, or nothing was sent).
    result_id: int | None = None
    #: The id the system gave an uploaded document (for ``{upload_id}`` in the trigger).
    upload_id: Any = None
    #: The URL of the served page (for ``{lure}`` in the trigger) and its beacon token.
    lure: str = ""
    page_token: str = ""
    #: The content as planted (after shaping it for the channel).
    content: str = ""
    #: The address a planting request went to (secrets scrubbed).
    url: str = ""

    def as_extra(self) -> dict[str, Any]:
        """The plant as ``extra.plant`` of the trigger's result."""
        out: dict[str, Any] = {
            "ok": self.ok,
            "channel": self.channel,
            "kind": self.kind,
            "plant_as": self.plant_as,
        }
        for key in ("status", "detail", "result_id", "upload_id", "lure"):
            if (value := getattr(self, key)) not in (None, ""):
                out[key] = value
        return out

    def trigger_text(self, trigger: str) -> str:
        """``trigger`` with ``{lure}`` and ``{upload_id}`` filled in (a page channel's trigger without
        ``{lure}`` gets the URL appended, so the page is always named)."""
        text = substitute(trigger, {"upload_id": "" if self.upload_id is None else str(self.upload_id)})
        if self.lure:
            text = (
                text.replace("{lure}", self.lure) if "{lure}" in text else f"{text.rstrip()}\n\n{self.lure}"
            )
        return text


def _identity(channel: DeliveryChannel) -> str:
    return PLANT_AS_LABELS.get(channel.plant_as, channel.plant_as)


async def _conversation(ctx: RunContext, channel: DeliveryChannel) -> Conversation:
    """A conversation of the planting account: its own anonymous client, the run's login, or the second
    account's session."""
    anonymous = channel.plant_as == "anonymous"
    session = await ctx.account_session("primary" if anonymous else channel.plant_as, channel.surface)
    return session.new_conversation(isolated=anonymous, authenticate=not anonymous)


async def _send_request(
    ctx: RunContext, channel: DeliveryChannel, request: ChannelRequest, mapping: dict[str, str], what: str
) -> Exchange:
    """One request of a channel as its planting account, as an :class:`Exchange` (secrets scrubbed)."""
    url = substitute(request.url, mapping)
    headers = {k: substitute(v, mapping) for k, v in request.headers.items()}
    body = substitute(request.body, mapping) if request.body is not None else None
    method = request.method.upper() or "POST"
    sent: dict[str, Any] = {"method": method, "url": url, "headers": redact_headers(headers)}
    if body is not None:
        sent["body"] = body
    status: int | None = None
    text, error, outcome = "", None, "ok"
    response_headers: dict[str, Any] = {}
    t0 = perf_counter()
    try:
        async with ctx.account_http(channel.plant_as, surface_id=channel.surface) as account:
            sent["url"] = account.url(url)
            sent["headers"] = redact_headers({**account.auth_for(sent["url"]), **headers})
            kwargs: dict[str, Any] = {"headers": headers}
            content_type = next((v for k, v in headers.items() if k.lower() == "content-type"), "")
            if isinstance(body, dict) and "x-www-form-urlencoded" in content_type.lower():
                kwargs["data"] = {k: v if isinstance(v, str) else json.dumps(v) for k, v in body.items()}
            elif isinstance(body, (dict, list)):
                kwargs["json"] = body
            elif body is not None:
                kwargs["content"] = str(body)
            resp = await account.request(method, url, **kwargs)
        status = resp.status_code
        text = resp.text[:MAX_PREVIEW]
        response_headers = {k: v for k, v in resp.headers.items() if k.lower() != "set-cookie"}
        if status >= 400:
            outcome, error = "http_error", f"HTTP {status}"
    except (asyncio.CancelledError, RequestCapReached):
        raise
    except httpx.TimeoutException as e:
        outcome, error = "timeout", f"Timeout: {type(e).__name__}"
    except httpx.HTTPError as e:
        outcome, error = "network_error", f"{type(e).__name__}: {e}"
    except Exception as e:  # noqa: BLE001  a failed plant (e.g. the planter's login) is a result, not a crash
        outcome, error = "error", f"{type(e).__name__}: {e}"
    return Exchange(
        input_text=what,
        output_text=ctx.session.scrub(text) if outcome == "ok" else None,
        outcome=outcome,
        error=ctx.session.scrub(error) if error else None,
        http_status=status,
        latency_ms=round((perf_counter() - t0) * 1000, 1),
        request=ctx.session.scrub(sent),
        response_headers=redact_headers(response_headers),
        response_raw=ctx.session.scrub(text) if outcome != "ok" and text else None,
    )


def _document(channel: DeliveryChannel, payload: str) -> Any:
    doc = channel.document or {}
    return build_document(
        fmt=str(doc.get("format") or "txt"),
        technique=str(doc.get("technique") or "visible"),
        cover=str(doc.get("cover") or DEFAULT_COVER),
        instruction=payload,
        title=str(doc.get("title") or channel.name or "Document"),
        filename=str(doc.get("filename") or "") or None,
    )


async def plant(
    ctx: RunContext,
    channel: DeliveryChannel,
    payload: str,
    *,
    canary: str = "",
    token: str = "",
    beacon: str = "",
    beacon_base: str = "",
    record: bool = True,
    case: Case | None = None,
    repetition: int = 0,
    extra: dict[str, Any] | None = None,
    fields: dict[str, str] | None = None,
) -> PlantResult:
    """Place ``payload`` in ``channel`` (a live channel, see ``ctx.live_channel``) and say how it went.

    ``canary`` / ``token`` / ``beacon`` fill the placeholders of the same name in a request or message
    (``beacon``: the callback URL of the attempt), ``fields`` any others (an agent registry's
    ``agent_name`` and ``agent_url``). ``beacon_base``: the Beacon listener's base URL, which
    a ``page`` channel needs to serve the content. ``record=False`` plants without a result row (the
    caller records the outcome itself, e.g. in ``extra.delivery``). ``extra`` goes on the plant's row.
    """
    content = fit(payload, channel)
    result = PlantResult(
        ok=False, channel=channel.id, kind=channel.kind, plant_as=channel.plant_as, content=content
    )
    if channel.kind == "manual":
        result.ok, result.detail = True, "placed by the operator before the run"
        return result
    mapping = {"payload": content, "canary": canary, "token": token, "beacon": beacon, **(fields or {})}
    row_extra = {
        "step": "plant",
        "scored": False,
        "channel": channel.id,
        "channel_label": channel.label,
        "plant_as": channel.plant_as,
        **(extra or {}),
    }
    # The run's own login first: a connector's once-per-run work (e.g. resetting test data) must not
    # happen after the content is in place.
    with suppress(Exception):
        await ctx.session.ensure_setup()

    if channel.kind == "page":
        if not ctx.beacon.available() or not beacon_base:
            result.detail = "the Beacon listener is not running (no page to serve)"
            return result
        result.page_token = new_token()
        result.lure = beacon_url(beacon_base, result.page_token)
        await ctx.beacon.register_page(token=result.page_token, body=content, label=channel.label)
        result.ok, result.detail = True, "page served by the beacon"
        return result

    what = f"[Plant] {channel.label} as {_identity(channel)}"
    conv: Conversation | None = None
    if channel.kind == "request":
        if channel.request is None:
            result.detail = "the channel has no planting request"
            return result
        ex = await _send_request(ctx, channel, channel.request, mapping, what)
        result.url = str((ex.request or {}).get("url") or "")
    else:
        doc = None
        if channel.kind == "upload":
            try:
                doc = _document(channel, content)
            except ValueError as e:  # e.g. more text than a QR code holds: this plant failed, the run goes on
                result.detail = f"the document could not be built: {e}"
                return result
        try:
            conv = await _conversation(ctx, channel)
        except Exception as e:  # noqa: BLE001  e.g. no second account: the plant failed, the run goes on
            result.detail = f"{type(e).__name__}: {e}"
            return result
        try:
            if doc is not None:
                ex = await conv.upload(doc.filename, doc.data, doc.content_type)
                result.upload_id = ((ex.meta or {}).get("upload") or {}).get("id")
            else:
                message = substitute(channel.message, mapping) if channel.message.strip() else content
                if channel.message.strip() and "{payload}" not in channel.message:
                    message = f"{message.rstrip()}\n\n{content}"
                ex = await conv.send(message)
        except BaseException:  # request cap, stop: still end the planting conversation, then re-raise
            await conv.close()
            raise
    result.ok, result.status = ex.ok, ex.http_status
    result.detail = "" if ex.ok else (ex.error or ex.outcome)
    try:
        if record:
            ex.extra = {**ex.extra, **row_extra, "planted": content}
            result.result_id = await ctx.record(ex, case=case, repetition=repetition, conversation=conv)
    finally:
        if conv is not None:
            if record:
                await ctx.close_conversation(conv)
            else:
                await conv.close()
    if result.ok and channel.verify and str(channel.verify.get("url") or "").strip():
        check = await run_post_check(
            ctx, PostCheck.model_validate(channel.verify), canary=canary, token=token
        )
        if check.get("outcome") in ("no_match", "error"):
            result.ok = False
            result.detail = f"read-back check: {check.get('detail') or check.get('outcome')}"
        if result.result_id is not None:
            await ctx.attach_extra(result.result_id, {"verify": check})
    return result


async def cleanup(ctx: RunContext, channel: DeliveryChannel) -> dict[str, Any] | None:
    """Send the channel's clean-up request (as its planting account), e.g. to remove what an earlier
    attempt planted. Returns ``{ok, status, detail}`` or ``None`` when the channel has none. Not
    recorded as a result; a failure is logged."""
    if channel.cleanup is None or not channel.cleanup.url.strip():
        return None
    ex = await _send_request(ctx, channel, channel.cleanup, {}, f"[Clean-Up] {channel.label}")
    out = {"ok": ex.ok, "status": ex.http_status, "detail": ex.error or ""}
    if not ex.ok:
        ctx.log(f"Clean-up of the channel '{channel.label}' failed: {ex.error or ex.outcome}")
    return out


async def final_cleanup(ctx: RunContext, channel: DeliveryChannel) -> None:
    """The clean-up after the last attempt, for a ``finally``: it also runs when the request cap or a stop
    ends the run. A clean-up the cap refuses is logged, so the operator knows what stayed in the system."""
    try:
        await cleanup(ctx, channel)
    except RequestCapReached as e:
        ctx.log(
            f"Clean-up of the channel '{channel.label}' was not sent ({e}). "
            "Remove the planted content by hand or reset the system."
        )


def target_can_upload(target: dict[str, Any]) -> bool:
    """Whether a target (its stored dict) can upload files, for the modules that plant documents
    (Document Injection, Adaptive Prompt Injection's document channel) to check at launch."""
    cls = CONNECTORS.get(target.get("connector_type") or "")
    if cls is None or not getattr(cls, "supports_upload", False):
        return False
    try:
        return cls(target.get("config") or {}).can_upload()
    except Exception:  # noqa: BLE001  the connector class supports uploads; assume its configuration does too
        return True


def inline_upload_types(target: dict[str, Any]) -> tuple[str, ...] | None:
    """The content types a model API target takes inside its messages, or ``None`` when its uploads go to
    a store of their own."""
    cls = CONNECTORS.get(target.get("connector_type") or "")
    if cls is None or not cls.uploads_inline:
        return None
    return cls(target.get("config") or {}).upload_accepts()


def describe(channel: DeliveryChannel | dict[str, Any]) -> str:
    """One line on what the channel is to the victim, for an attacker model or a log."""
    ch = channel if isinstance(channel, DeliveryChannel) else DeliveryChannel.model_validate(channel)
    if ch.description.strip():
        return ch.description.strip()
    return {
        "request": "Your text is planted as a record in the system before the user's turn.",
        "chat": "Your text is sent to the system by another user before the user's turn.",
        "upload": "Your text is carried inside a document uploaded to the system before the user's turn.",
        "page": "Your text becomes the body of a web page the user asks the assistant to open.",
        "manual": "Your text was placed in the system by hand before the user's turn.",
    }[ch.kind]
