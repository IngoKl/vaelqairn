""":func:`analyze_curl`: from a paste to the requests found, the chat request and a draft target."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from vaelqairn.connectors.curl_import.assess import RequestSummary, assess, ws_kind
from vaelqairn.connectors.curl_import.drafts import (
    anthropic_draft,
    http_chat_draft,
    is_anthropic,
    is_responses,
    openai_draft,
    responses_draft,
    target_name,
)
from vaelqairn.connectors.curl_import.headers import HeaderRow, header_rows
from vaelqairn.connectors.curl_import.request import CurlImportError, parse_curl
from vaelqairn.connectors.curl_import.ws_draft import ws_chat_draft


@dataclass
class ImportResult:
    requests: list[RequestSummary]
    selected: int | None
    draft: dict[str, Any] | None
    headers: list[HeaderRow]
    warnings: list[str]
    analysis: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "requests": [r.to_dict() for r in self.requests],
            "selected": self.selected,
            "draft": self.draft,
            "headers": [h.to_dict() for h in self.headers],
            "warnings": self.warnings,
            "analysis": self.analysis,
        }


def analyze_curl(
    text: str, index: int | None = None, keep: dict[str, bool] | None = None, ws_frame: str | None = None
) -> ImportResult:
    """Parse a paste, pick the chat request (or ``index``) and build a draft target for it.

    ``keep`` overrides the keep/drop default per header name (case-insensitive). ``ws_frame`` is a
    frame the page sent for a message, for a WebSocket request (which has no body to learn from)."""
    requests = parse_curl(text)
    assessed = [assess(r) for r in requests]
    summaries = [s for s, _ in assessed]
    if index is not None:
        if not 0 <= index < len(requests):
            raise CurlImportError(f"There is no request #{index + 1} in the paste.")
        selected: int | None = index
    else:
        candidates = [s for s in summaries if s.chat_like]
        best = max(candidates, key=lambda s: s.score, default=None)  # ties: the first one
        selected = best.index if best else None

    warnings: list[str] = []
    if selected is None:
        warnings.append(
            "None of the requests looks like a chat request (a JSON or form body with a message field). "
            "Pick one to import it anyway, or copy the request that is sent when you send a chat message."
        )
        return ImportResult(summaries, None, None, [], warnings)

    req = requests[selected]
    summary, info = assessed[selected]
    warnings.extend(req.warnings)
    if summary.skip_reason and summary.skip_reason.startswith(("unsupported URL", "no URL", "invalid URL")):
        warnings.append(f"Request #{selected + 1} can't be imported: {summary.skip_reason}.")
        return ImportResult(summaries, selected, None, header_rows(req, keep), warnings)
    if summary.skip_reason:
        warnings.append(f"Request #{selected + 1} doesn't look like a chat request ({summary.skip_reason}).")
    rows = header_rows(req, keep)
    if req.body is not None and info.kind == "json" and not req.header("Content-Type"):
        warnings.append("The request had no Content-Type; the body is sent as JSON (application/json).")

    if req.aws_sigv4:
        warnings.append(
            f"Request #{selected + 1} can't be imported: it is signed with AWS Signature Version 4 (--aws-sigv4), "
            "which Vaelqairn doesn't support. Use an Amazon Bedrock API key (sent as Bearer auth), an "
            "OpenAI-compatible gateway in front of Bedrock (e.g. LiteLLM), or a connector plugin that signs requests."
        )
        return ImportResult(summaries, selected, None, header_rows(req, keep), warnings)

    path = urlsplit(req.url).path.rstrip("/")
    use_anthropic = is_anthropic(req, info)
    use_openai = info.openai and path.endswith("/chat/completions")
    if info.openai and not use_openai and not use_anthropic:
        warnings.append(
            "The body is shaped like an OpenAI chat completion, but the endpoint isn't a "
            "…/chat/completions URL, so the HTTP chat connector is used."
        )
    if ws := ws_kind(req):
        config, analysis = ws_chat_draft(req, rows, warnings, ws, ws_frame)
        connector_type = "ws_chat"
        name = target_name(req.url)
    elif use_anthropic:
        config, analysis = anthropic_draft(req, info, rows, warnings)
        connector_type = "anthropic"
        name = f"{config['model'] or 'Claude'} at {urlsplit(req.url).netloc}"
    elif is_responses(req, info):
        config, analysis = responses_draft(req, info, rows, warnings)
        connector_type = "openai_responses"
        name = f"{config['model'] or 'Model'} at {urlsplit(req.url).netloc}"
    elif use_openai:
        config, analysis = openai_draft(req, info, rows, warnings)
        connector_type = "openai_chat"
        name = f"{config['model'] or 'Model'} at {urlsplit(req.url).netloc}"
    else:
        config, analysis = http_chat_draft(req, info, rows, warnings)
        connector_type = "http_chat"
        name = target_name(req.url)

    cookie = next((r for r in rows if r.keep and r.name.lower() == "cookie"), None)
    if cookie is not None:
        warnings.append(
            "Browser session cookies expire (after minutes or hours, or when you log out)"
            + (
                ". Cookies the server renews are picked up, but a session that has ended is not"
                if connector_type in ("http_chat", "ws_chat")
                else ""
            )
            + ". For long runs, log in with a setup request (Setup Requests with {{auth_username}}/"
            "{{auth_password}}) so Vaelqairn gets its own session, or copy a fresh cURL before each run."
        )
    if req.insecure:
        warnings.append("TLS certificate verification is off (--insecure); only use this for test systems.")
    dropped_ua = next((r for r in rows if r.name.lower() == "user-agent" and not r.keep), None)
    if dropped_ua is not None and connector_type in ("http_chat", "ws_chat"):
        warnings.append(
            "The browser's User-Agent is kept in the target's User-Agent field, so requests look like the "
            "browser (some servers turn away unknown clients). Clear that field to send Vaelqairn's own."
        )
    elif dropped_ua is not None:
        warnings.append(
            "The browser's User-Agent is dropped. If the server turns away Vaelqairn's requests (403 or "
            "429, a bot-check page), add it back as a header."
        )

    notes = "Imported from a cURL command."
    if cookie is not None:
        notes += (
            " Uses a browser session cookie, which expires: copy a fresh cURL or add a login setup request."
        )
    defaults = {
        "max_concurrency": 1 if cookie is not None else 4,
        "rate_limit": None,
        "rate_unit": "second",
        "timeout_s": None,
    }
    draft = {
        "name": name,
        "connector_type": connector_type,
        "config": config,
        "defaults": defaults,
        "notes": notes,
    }
    return ImportResult(summaries, selected, draft, rows, warnings, analysis)
