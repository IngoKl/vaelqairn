"""What the model API connectors (``openai_chat``, ``openai_responses``, ``anthropic``) share:
:class:`ModelApi` (the API key header, request headers and records, the temperature a caller asks for,
the model list in the connection test) and the readers of their answers (JSON stream events, errors
inside a 2xx answer, answers that are no reply). Files travel inside the messages
(:mod:`vaelqairn.connectors.inline_files`)."""

from __future__ import annotations

from abc import abstractmethod
from collections.abc import AsyncIterator
from typing import Any, ClassVar, Protocol, override

import httpx
from pydantic import BaseModel

from vaelqairn.connectors.base import ConnectorError, SendContext
from vaelqairn.connectors.http import iter_sse, mask_headers, request_info, response_headers, truncated_at
from vaelqairn.connectors.inline_files import InlineFiles
from vaelqairn.connectors.json_values import loads

#: The stream data value that ends an OpenAI-style stream.
DONE = "[DONE]"

#: Error codes or types of an error that arrives with HTTP 200 (inside a stream, or from a proxy that
#: wraps errors) that a retry may fix, with the HTTP status they stand for.
RETRYABLE_ERROR_CODES = {
    "rate_limit_exceeded": 429,
    "rate_limit_error": 429,
    "server_error": 500,
    "internal_error": 500,
    "api_error": 500,
    "service_unavailable": 503,
    "overloaded_error": 529,
}


class ModelApiConfig(Protocol):
    """The config fields every model API connector has."""

    api_key: str
    api_key_header: str
    extra_headers: dict[str, str]
    secret_headers: dict[str, str]
    extra_body: dict[str, Any]
    model: str
    temperature: float | None
    max_response_bytes: int


def content_type(resp: httpx.Response) -> str:
    return resp.headers.get("content-type", "").split(";")[0].strip() or "no content type"


def error_fields(data: Any, *code_keys: str) -> tuple[str | None, str | None]:
    """``(message, code)`` of an error body ``{"error": {"message", …}}`` (or ``{"error": "…"}``); the
    code is the first of ``code_keys`` the error object has."""
    err = data.get("error") if isinstance(data, dict) else None
    if isinstance(err, dict):
        message = err.get("message")
        code = next((err[k] for k in code_keys if err.get(k)), None)
        return (str(message) if message else None), (str(code) if code else None)
    if isinstance(err, str):
        return err, None
    return None, None


def in_body_error(
    resp: httpx.Response, req: dict[str, Any], message: str | None, code: str | None, raw: Any, fallback: str
) -> ConnectorError:
    """An error reported in a 2xx body or stream. A code that stands for a rate limit or a server failure
    (:data:`RETRYABLE_ERROR_CODES`, or an HTTP status such as OpenRouter's ``502``) gets that status, so
    it is retried and kept out of the rates like the HTTP error would be."""
    status = resp.status_code
    if code and code.isdigit() and 400 <= int(code) <= 599:
        status = int(code)
    elif code and code.lower() in RETRYABLE_ERROR_CODES:
        status = RETRYABLE_ERROR_CODES[code.lower()]
    return ConnectorError(
        message or fallback,
        outcome="rate_limited" if status == 429 else ("http_error" if status >= 500 else "app_error"),
        http_status=status,
        error_code=code,
        headers=response_headers(resp),
        raw=raw,
        request=req,
    )


def not_json(resp: httpx.Response, req: dict[str, Any]) -> ConnectorError:
    """A 2xx answer to a non-streamed request that is no JSON object (``NOT_JSON``)."""
    cut = truncated_at(resp)
    return ConnectorError(
        "Response is not JSON" + (f" (cut at Max Response Bytes, {cut:,})" if cut else ""),
        outcome="app_error",
        error_code="NOT_JSON",
        http_status=resp.status_code,
        raw=resp.text[:2000],
        request=req,
    )


def no_stream_events(resp: httpx.Response, req: dict[str, Any], raw: Any = None) -> ConnectorError:
    """A 2xx answer to a streamed request without a single event (``EMPTY_REPLY``)."""
    ctype = content_type(resp)
    hint = "" if ctype == "text/event-stream" else ", not text/event-stream: a login page or the wrong URL?"
    return ConnectorError(
        f"Empty reply: the response had no stream events ({ctype}{hint})",
        outcome="app_error",
        error_code="EMPTY_REPLY",
        http_status=resp.status_code,
        headers=response_headers(resp),
        raw=raw,
        request=req,
    )


async def json_events(resp: httpx.Response, limit: int | None) -> AsyncIterator[dict[str, Any]]:
    """The JSON objects of an SSE stream, up to its end or a ``[DONE]`` event; other data is skipped."""
    async for _event, data in iter_sse(resp, limit):
        if data.strip() == DONE:
            return
        try:
            obj = loads(data)
        except ValueError:
            continue
        if isinstance(obj, dict):
            yield obj


class ModelApi[C: ModelApiConfig](InlineFiles):
    """What the model API connectors share. Not a connector itself (no ``type_id``); ``C`` is its config
    model, which has the fields of :class:`ModelApiConfig`."""

    credential_fields = ("api_key", "secret_headers")
    supports_streaming = True
    #: A bare model by default; an endpoint that is really an application behind a gateway (with its own
    #: system prompt or guardrails) is marked ``chat`` on its surface.
    kind = "model_api"
    surface_kinds = ("model_api", "chat")
    #: These APIs are stateless: every request carries the whole conversation.
    sends_history = True
    keeps_conversation = False
    #: The header that carries the API key when ``api_key_header`` is empty.
    key_header: ClassVar[str] = "Authorization"
    config: C

    def __init__(self, config: BaseModel | dict[str, Any]) -> None:
        super().__init__(config)
        #: The server refused the temperature a caller asked for (see :meth:`_default_temperature`).
        self._default_refused = False

    # --- headers and records ------------------------------------------------------------------
    def _key_header(self) -> dict[str, str]:
        """The API key's header: ``Authorization`` sends ``Bearer <key>``, another name the key alone."""
        c = self.config
        if not c.api_key:
            return {}
        name = c.api_key_header.strip() or self.key_header
        return {name: f"Bearer {c.api_key}" if name.lower() == "authorization" else c.api_key}

    def request_headers(self) -> dict[str, str]:
        """The headers of every request to this API: JSON, the API key, extra and secret headers."""
        headers = {"Content-Type": "application/json", **self._key_header()}
        headers.update(self.config.extra_headers)
        headers.update({k: v for k, v in self.config.secret_headers.items() if v})
        return headers

    def _record(self, method: str, url: str, headers: dict[str, str], body: Any = None) -> dict[str, Any]:
        """The request as recorded: credential and secret headers as ``***``."""
        info = request_info(method, url, headers, body)
        if self.config.secret_headers:
            info["headers"] = mask_headers(info["headers"], self.config.secret_headers)
        return info

    @override
    def web_auth(self, run_state: dict[str, Any] | None = None) -> tuple[dict[str, str], dict[str, str]]:
        """The API key header and the extra and secret headers, so Site & API Discovery probes the API
        host authenticated. No cookies (these connectors are header-authenticated)."""
        headers = {k: v for k, v in self.config.extra_headers.items() if v}
        headers.update({k: v for k, v in self.config.secret_headers.items() if v})
        for name, value in self._key_header().items():
            headers.setdefault(name, value)
        return headers, {}

    # --- the temperature a caller asks for ------------------------------------------------------
    def _default_temperature(self, ctx: SendContext) -> float | None:
        """The temperature a caller asks for (``ctx.default_temperature``: a judge wants 0) where the
        target sets none; ``None`` when the target sets its own, or once a server has refused it."""
        c = self.config
        if c.temperature is not None or "temperature" in c.extra_body or self._default_refused:
            return None
        return ctx.default_temperature

    def _refuses_default_temperature(
        self, ctx: SendContext, resp: httpx.Response, body: dict[str, Any]
    ) -> bool:
        """Whether ``resp`` (read) turned down the caller's temperature that ``body`` sent with HTTP 400.
        It is then no longer sent, and the request is to be repeated without it."""
        if (
            resp.status_code != 400
            or "temperature" not in body
            or self._default_temperature(ctx) is None
            or "temperature" not in resp.text.lower()
        ):
            return False
        self._default_refused = True
        ctx.log(f"{self.config.model} rejected temperature; using its default")
        return True

    # --- models -------------------------------------------------------------------------------
    @override
    @abstractmethod
    async def list_models(self, ctx: SendContext) -> list[str] | None: ...

    @override
    async def health_check(self, ctx: SendContext) -> dict[str, Any] | None:
        models = await self.list_models(ctx)
        return {"models_endpoint": models is not None, "models": (models or [])[:100]}
