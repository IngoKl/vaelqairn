"""Import a target from a cURL command, then learn how it answers with one real request.

``POST /api/targets/from-curl`` parses the paste (no network). ``POST /api/targets/learn-response``
sends one message through the real connector code path (URL, headers, secrets, body template,
setup requests, TLS) and learns the reply / conversation-id / error paths from the answer; the
learned config is then checked by replaying the captured answer through the connector again, so
what it reports is what runs will do. Creating the target uses the normal ``POST /api/targets``.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

import httpx
from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field

from vaelqairn import registry
from vaelqairn.api.deps import AppState, bad_request, not_installed, state
from vaelqairn.connectors.curl_import import CurlImportError, analyze_curl
from vaelqairn.connectors.http import jget
from vaelqairn.connectors.response_learn import detect_format, learn_http_chat, learn_ws_chat
from vaelqairn.connectors.ws_chat import WsChatConfig, assemble
from vaelqairn.engine.conversation import ConnectorSession, Exchange
from vaelqairn.engine.launch import LaunchError, build_connector
from vaelqairn.schemas import Strict
from vaelqairn.secrets import (
    env_secret_values,
    nested_secret_values,
    resolve_env,
    scrub,
    scrub_list,
    secret_fields,
)

log = logging.getLogger("vaelqairn.api")

router = APIRouter(prefix="/targets", tags=["targets"])

#: Response bodies longer than this are truncated in the answer (the learning sees all of it).
MAX_BODY_CHARS = 200_000


class FromCurlIn(Strict):
    curl: str = Field(..., max_length=5_000_000)
    #: Which request of the paste to import (default: the most chat-like one).
    index: int | None = Field(default=None, ge=0)
    #: Keep (true) or drop (false) headers by name, overriding the defaults.
    keep: dict[str, bool] = Field(default_factory=dict)
    #: A WebSocket request: a frame the page sent for a message (the request itself has no body).
    ws_frame: str | None = Field(default=None, max_length=1_000_000)


@router.post("/from-curl")
async def from_curl(body: FromCurlIn) -> dict[str, Any]:
    try:
        return analyze_curl(body.curl, index=body.index, keep=body.keep, ws_frame=body.ws_frame).to_dict()
    except CurlImportError as e:
        raise bad_request(str(e)) from None
    except ValueError as e:  # e.g. a malformed URL somewhere in the paste: a 400, not a 500
        raise bad_request(f"Could not read the cURL command: {e}") from None
    except RecursionError:  # a JSON body or frame nested thousands of levels deep
        raise bad_request("Could not read the cURL command: its JSON is nested too deeply.") from None


class CapturedResponse(BaseModel):
    status: int = Field(default=200, ge=100, le=599)
    content_type: str = ""
    body: str = ""
    headers: dict[str, str] = Field(default_factory=dict)


class LearnIn(Strict):
    connector_type: str = "http_chat"
    config: dict[str, Any] = Field(default_factory=dict)
    message: str = "Hi"
    #: Some systems take minutes per reply.
    timeout_s: float = Field(default=180.0, ge=1, le=3600)
    #: False: keep the config's paths and only check them (e.g. after editing them by hand).
    detect: bool = True
    #: Evaluate against this captured response instead of sending a request.
    replay: CapturedResponse | None = None


def _secrets_of(connector_type: str, config: dict[str, Any]) -> tuple[str, ...]:
    """What to scrub from an unexpected error: the secret fields' (resolved) values and secret
    ``${ENV:NAME}`` values."""
    cls = registry.CONNECTORS.get(connector_type)
    if cls is None:
        return ()
    resolved = resolve_env(config)
    values: list[Any] = [*env_secret_values(config), *nested_secret_values(resolved)]
    for name in secret_fields(cls.Config):
        v = resolved.get(name)
        values.extend(v.values() if isinstance(v, dict) else [v])  # secret_headers, cookies: each value
    return scrub_list(values)


def _status_hint(status: int, body: str) -> str | None:
    low = body[:5000].lower()
    if status == 419 or (status in (400, 401, 403) and ("csrf" in low or "xsrf" in low)):
        return (
            "The server mentions CSRF. Keep the Origin and Referer headers and any X-CSRF-Token / X-XSRF-Token "
            "header, and copy a fresh cURL: CSRF tokens belong to one session."
        )
    if status in (401, 403):
        return (
            "The server rejected the request. The session cookie or token may have expired (send a chat message "
            "in the browser and copy a fresh cURL right away), or a header the server checks was dropped "
            "(Origin, Referer, X-Requested-With, User-Agent)."
        )
    if status == 404:
        return "The endpoint wasn't found. Check the URL."
    if status == 405:
        return "The endpoint doesn't accept this method. Check the method and URL."
    if status in (400, 413, 415, 422):
        return (
            "The server rejected the request body. Check the Body Template: the message field, the "
            "conversation id format, the Content-Type and any fields the server requires."
        )
    if status == 429:
        return "Rate limited. Wait a moment, and set the target's Rate Limit before running."
    if status >= 500:
        return "The server failed to answer. Try again; if it keeps failing, check the Body Template."
    return None


def _network_hint(error: str, timeout_s: float) -> str:
    low = error.lower()
    if any(s in low for s in ("certificate", "ssl", "tls")):
        return (
            "The TLS connection failed. For a test server with a self-signed certificate, turn off Verify TLS "
            "(curl's --insecure); otherwise check the host name in the URL."
        )
    if "timeout" in low or "timed out" in low:
        return (
            f"No answer within {timeout_s:g} s. Some systems take minutes per reply: raise the timeout and "
            "try again."
        )
    if "getaddrinfo" in low or "name or service" in low or "nodename" in low or "resolve" in low:
        return "The host name couldn't be resolved. Check the URL (and VPN or proxy settings)."
    return "Couldn't connect. Is the server running and reachable from this machine (VPN, firewall, port)?"


def _failure_hint(error: str | None, session: ConnectorSession | None, timeout_s: float) -> str:
    """The hint when no exchange happened: without a session the connector could not even be built
    (invalid configuration, unknown connector), which no network advice would fix."""
    if session is None:
        return "Check the configuration: the connector could not be set up with it."
    return _network_hint(error or "", timeout_s)


def _base(**kw: Any) -> dict[str, Any]:
    out: dict[str, Any] = {
        "ok": False,
        "error": None,
        "hint": None,
        "status": None,
        "elapsed_ms": None,
        "content_type": "",
        "headers": {},
        "body": "",
        "body_truncated": False,
        "format": "empty",
        "streamed": False,
        "reply_path": None,
        "reply_text": None,
        "reply_candidates": [],
        "chunk_path": None,
        "conversation_id_path": None,
        "conversation_id": None,
        "error_shape": None,
        "verified": None,
        "config": None,
        "notes": [],
        "suggested_defaults": None,
        "request": None,
    }
    out.update(kw)
    return out


def _header(headers: dict[str, Any], name: str) -> str:
    return next((str(v) for k, v in headers.items() if k.lower() == name), "")


def _headers(ex: Exchange) -> dict[str, str]:
    """The response headers as text (the exchange scrubbed their secret values already)."""
    return {str(k): str(v) for k, v in ex.response_headers.items()}


def _body_text(ex: Exchange) -> str:
    if ex.ok:
        return ex.output_text or ""
    raw = ex.response_raw
    if raw is None:
        return ""
    return raw if isinstance(raw, str) else json.dumps(raw, ensure_ascii=False, indent=2)


async def _send_one(
    st: AppState, connector_type: str, config: dict[str, Any], message: str, timeout_s: float
) -> tuple[Exchange | None, str | None, ConnectorSession | None, str | None]:
    """(exchange, error, session, conversation id sent) for one message through the connector."""
    try:
        connector = build_connector(
            {"connector_type": connector_type, "config": config}, timeout_override=timeout_s
        )
    except LaunchError as e:
        return None, str(e), None, None
    except KeyError:
        return None, not_installed(connector_type), None, None
    session = ConnectorSession(connector, transport=st.runs.transport)
    conv = session.new_conversation(paced=False, max_retries=0)
    try:
        async with asyncio.timeout(timeout_s + 30):
            ex = await conv.send(message)
    except TimeoutError:
        return None, f"No answer within {timeout_s:g} s.", session, None
    except BaseException:  # e.g. the request was cancelled: the caller never gets the session to close
        await asyncio.shield(session.aclose())
        raise
    finally:
        try:
            await conv.close()
        except Exception:  # closing must not hide the result
            log.debug("Closing the learning conversation failed", exc_info=True)
    return ex, None, session, conv.state.get("conversation_id")


async def _verify(config: dict[str, Any], captured: CapturedResponse, message: str) -> dict[str, Any]:
    """Replay the captured answer through the connector with ``config``: what a run would record."""
    cfg = {**config, "setup_requests": [], "session_init": None}
    if cfg.get("conversation_mode") == "session_init":
        cfg["conversation_mode"] = "server_id"
    payload = captured.body.encode("utf-8")
    content_type = captured.content_type or "application/octet-stream"

    def answer(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(captured.status, headers={"content-type": content_type}, content=payload)

    try:
        connector = build_connector({"connector_type": "http_chat", "config": cfg})
    except (LaunchError, KeyError) as e:
        return {"ok": False, "outcome": "error", "error": str(e), "reply_text": None, "conversation_id": None}
    session = ConnectorSession(connector, transport=httpx.MockTransport(answer))
    conv = session.new_conversation(paced=False, max_retries=0, adopt={})
    try:
        ex = await conv.send(message)
    finally:
        await conv.close()
        await session.aclose()
    return {
        "ok": ex.ok,
        "outcome": ex.outcome,
        "error": ex.error,
        "error_code": ex.error_code,
        "reply_text": ex.output_text,
        "conversation_id": conv.state.get("conversation_id"),
        "meta": ex.meta,
    }


async def _learn_http_chat(st: AppState, body: LearnIn) -> dict[str, Any]:
    config = dict(body.config)
    sent_cid: str | None = None
    request: dict[str, Any] | None = None
    elapsed: float | None = None
    if body.replay is not None:
        captured = body.replay
    else:
        # The real request goes through the connector unchanged except that the answer is taken as
        # text, so it can be inspected whatever its format; the learned paths are checked below.
        probe = {**config, "response_type": "text"}
        ex, error, session, sent_cid = await _send_one(st, "http_chat", probe, body.message, body.timeout_s)
        try:
            if ex is None:
                return _base(error=error, hint=_failure_hint(error, session, body.timeout_s), config=config)
            request, elapsed = ex.request, ex.latency_ms
            if ex.http_status is None or (ex.error or "").startswith("Setup request"):
                err = ex.error or ex.outcome
                hint = (
                    _network_hint(err, body.timeout_s)
                    if ex.outcome in ("network_error", "timeout")
                    else "Check the configuration (and the setup requests, if any)."
                )
                return _base(
                    error=err,
                    hint=hint,
                    status=ex.http_status,
                    elapsed_ms=elapsed,
                    request=request,
                    config=config,
                )
            # The answer may echo a credential: scrubbed like a run's record.
            captured = CapturedResponse(
                status=ex.http_status,
                content_type=_header(ex.response_headers, "content-type"),
                body=session.scrub(_body_text(ex)) if session is not None else _body_text(ex),
                headers=_headers(ex),
            )
        finally:
            if session is not None:
                await session.aclose()

    out = _base(
        status=captured.status,
        elapsed_ms=elapsed,
        content_type=captured.content_type,
        headers=captured.headers,
        body=captured.body[:MAX_BODY_CHARS],
        body_truncated=len(captured.body) > MAX_BODY_CHARS,
        format=detect_format(captured.body, captured.content_type),
        request=request,
        config=config,
    )
    out["streamed"] = out["format"] in ("sse", "ndjson")
    if body.detect:
        learned = learn_http_chat(
            config,
            status=captured.status,
            content_type=captured.content_type,
            body=captured.body,
            headers=captured.headers,
            sent_message=body.message,
            sent_conversation_id=sent_cid,
        )
        config = learned.config
        out.update(
            reply_path=learned.reply_path,
            reply_text=learned.reply_text,
            reply_candidates=[c.to_dict() for c in learned.candidates[:8]],
            chunk_path=learned.chunk_path,
            conversation_id_path=learned.conversation_id_path,
            conversation_id=learned.conversation_id,
            error_shape=learned.error.to_dict(),
            config=config,
            notes=learned.notes,
            suggested_defaults=learned.suggested_defaults,
        )
    verified = await _verify(config, captured, body.message)
    out["verified"] = verified
    out["ok"] = bool(verified.get("ok"))
    if not body.detect:
        out["reply_text"] = verified.get("reply_text")
        out["reply_path"] = config.get("chunk_path") if out["streamed"] else config.get("reply_path")
        out["conversation_id_path"] = config.get("conversation_id_path")
        out["conversation_id"] = verified.get("conversation_id")
    if captured.status >= 400:
        out["error"] = f"HTTP {captured.status}" + (f": {verified['error']}" if verified.get("error") else "")
        out["hint"] = _status_hint(captured.status, captured.body)
    elif not out["ok"]:
        out["error"] = verified.get("error") or "No reply found in the response."
        if out["format"] == "text" and "<html" in captured.body[:2000].lower():
            out["hint"] = (
                "The server answered with an HTML page (often a login page): the session cookie may have "
                "expired. Copy a fresh cURL."
            )
        else:
            out["hint"] = "Check the paths below against the response, then press Check Paths."
    return out


#: The learning probe listens until the server has been quiet this long (a slow first token or a
#: typing indicator must not end it early).
WS_PROBE_IDLE_S = 6.0


def _ws_frames(recorded: Any) -> list[Any]:
    """What the paths see of recorded frames (Socket.IO control packets have no ``data``)."""
    return [f["data"] for f in recorded or [] if isinstance(f, dict) and "data" in f]


def _ws_verify(config: dict[str, Any], frames: list[Any]) -> dict[str, Any]:
    """Assemble the captured frames with ``config``: the reply a run would record."""
    try:
        cfg = WsChatConfig.model_validate(config)
    except ValueError as e:
        return {"ok": False, "outcome": "error", "error": f"Invalid configuration: {e}", "reply_text": None}
    asm = assemble(cfg, frames)
    cid = None
    if cfg.conversation_id_path:
        values = (jget(f, cfg.conversation_id_path) for f in frames if isinstance(f, (dict, list)))
        cid = next((str(v) for v in values if v not in (None, "")), None)
    if asm.error:
        return {
            "ok": False,
            "outcome": "app_error",
            "error": asm.error[0],
            "error_code": asm.error[1],
            "reply_text": asm.text.text or None,
            "conversation_id": cid,
        }
    ok = asm.answered > 0  # a reply that only calls tools (or is flagged blocked) answers too
    return {
        "ok": ok,
        "outcome": "ok" if ok else "app_error",
        "error": None if ok else "No frame matched the Frame Filter and Text Path.",
        "reply_text": (asm.text.text or None) if ok else None,
        "conversation_id": cid,
        "ended_by": asm.ended,
    }


async def _learn_ws_chat(st: AppState, body: LearnIn) -> dict[str, Any]:
    """WebSocket: send one message, listen to every frame until the server is quiet, then learn which
    frames carry the reply, where its text is and how it ends. The answer's ``body`` is the frames as
    JSON (``{"greeting", "frames"}``), which Check Paths replays offline."""
    config = dict(body.config)
    request: dict[str, Any] | None = None
    elapsed: float | None = None
    greeting: list[Any] = []
    secrets: tuple[str, ...] = ()  # the probe session's secrets, resolved ${ENV:…} values included
    if body.replay is not None:
        try:
            captured = json.loads(body.replay.body or "{}")
        except ValueError:
            raise bad_request("The captured frames are not valid JSON") from None
        frames = captured.get("frames", []) if isinstance(captured, dict) else captured
        greeting = captured.get("greeting", []) if isinstance(captured, dict) else []
    else:
        # The probe sees everything: every frame counts as reply text, the reply ends only after a
        # quiet spell, and what the server sends on connect (a greeting) is set aside.
        probe = {
            **config,
            "frame_filter": "",
            "text_path": "",
            "error_path": "",
            "end_mode": "idle",
            "end_match": "",
            "done_marker": "",
            "idle_timeout_s": max(float(config.get("idle_timeout_s") or 0), WS_PROBE_IDLE_S),
            "connect_wait_s": max(float(config.get("connect_wait_s") or 0), 1.0),
            "sio_reply_events": [],
        }
        ex, error, session, _ = await _send_one(st, "ws_chat", probe, body.message, body.timeout_s)
        try:
            if ex is None:
                return _base(error=error, hint=_failure_hint(error, session, body.timeout_s), config=config)
            request, elapsed = ex.request, ex.latency_ms
            raw = ex.response_raw if isinstance(ex.response_raw, dict) else {}
            frames = _ws_frames(raw.get("frames"))
            greeting = _ws_frames(((request or {}).get("connect") or {}).get("received"))
            if not ex.ok and not frames:
                hint = (
                    _status_hint(ex.http_status, ex.error or "")
                    if ex.http_status
                    else _network_hint(ex.error or "", body.timeout_s)
                )
                return _base(
                    error=ex.error or ex.outcome,
                    hint=hint,
                    status=ex.http_status,
                    elapsed_ms=elapsed,
                    request=request,
                    config=config,
                )
        finally:
            if session is not None:
                secrets = session.secrets
                await session.aclose()
    # As for HTTP chat: the frames may echo a credential.
    text = scrub(json.dumps({"greeting": greeting, "frames": frames}, ensure_ascii=False, indent=2), secrets)
    out = _base(
        status=101,
        elapsed_ms=elapsed,
        content_type="websocket",
        body=text[:MAX_BODY_CHARS],
        body_truncated=len(text) > MAX_BODY_CHARS,
        format="ws",
        streamed=len(frames) > 1,
        request=request,
        config=config,
    )
    if body.detect:
        learned = learn_ws_chat(config, frames, sent_message=body.message, greeting=greeting)
        config = learned.config
        out.update(
            reply_path=learned.reply_path,
            reply_text=learned.reply_text,
            chunk_path=learned.chunk_path,
            conversation_id_path=learned.conversation_id_path,
            conversation_id=learned.conversation_id,
            error_shape=learned.error.to_dict() if learned.error.error_path else None,
            config=config,
            notes=learned.notes,
            streamed=learned.streamed,
        )
    verified = _ws_verify(config, frames)
    out["verified"] = verified
    out["ok"] = bool(verified.get("ok"))
    if not body.detect:
        out["reply_text"] = verified.get("reply_text")
        out["reply_path"] = out["chunk_path"] = config.get("text_path")
        out["conversation_id_path"] = config.get("conversation_id_path")
        out["conversation_id"] = verified.get("conversation_id")
    if not out["ok"]:
        out["error"] = verified.get("error") or "No reply found in the frames."
        out["hint"] = "Check the Frame Filter and Text Path against the frames below, then press Check Paths."
    return out


async def _learn_other(st: AppState, body: LearnIn) -> dict[str, Any]:
    """Connectors that know their response format (openai_chat, plugins): just send the message."""
    ex, error, session, _ = await _send_one(
        st, body.connector_type, dict(body.config), body.message, body.timeout_s
    )
    try:
        if ex is None or session is None:  # no exchange: either no session or a timeout
            return _base(error=error, hint=_failure_hint(error, session, body.timeout_s), config=body.config)
        text = _body_text(ex) if not ex.ok else json.dumps(ex.response_raw, ensure_ascii=False, indent=2)
        text = session.scrub(text)  # as for HTTP chat: the answer may echo a credential
        out = _base(
            ok=ex.ok,
            status=ex.http_status,
            elapsed_ms=ex.latency_ms,
            content_type=_header(ex.response_headers, "content-type"),
            headers=_headers(ex),
            body=text[:MAX_BODY_CHARS],
            body_truncated=len(text) > MAX_BODY_CHARS,
            format="sse" if ex.chunk_count else "json",
            streamed=bool(ex.chunk_count),
            reply_text=ex.output_text,
            config=body.config,
            request=ex.request,
            verified={"ok": ex.ok, "outcome": ex.outcome, "error": ex.error, "reply_text": ex.output_text},
        )
        if not ex.ok:
            out["error"] = ex.error or ex.outcome
            out["hint"] = (
                _status_hint(ex.http_status, text)
                if ex.http_status
                else _network_hint(ex.error or "", body.timeout_s)
            )
        return out
    finally:
        if session is not None:
            await session.aclose()


@router.post("/learn-response")
async def learn_response(body: LearnIn, st: AppState = Depends(state)) -> dict[str, Any]:
    """Send one message with a draft config and learn the reply / conversation-id / error paths.

    Never fails with a 500: network, TLS, HTTP and parsing problems come back as ``error`` + ``hint``."""
    if body.replay is not None and body.connector_type not in ("http_chat", "ws_chat"):
        raise bad_request(
            "Replaying a captured response is only supported for the HTTP and WebSocket chat connectors"
        )
    try:
        if body.connector_type == "http_chat":
            return await _learn_http_chat(st, body)
        if body.connector_type == "ws_chat":
            return await _learn_ws_chat(st, body)
        return await _learn_other(st, body)
    except Exception as e:  # reported to the dialog instead of a 500 (a cancellation is no Exception)
        if getattr(e, "status_code", None) == 400:
            raise
        message = scrub(f"{type(e).__name__}: {e}", _secrets_of(body.connector_type, body.config))
        return _base(error=message, hint="Unexpected error while learning the response.", config=body.config)
