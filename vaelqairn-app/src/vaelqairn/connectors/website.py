"""Connector for a website surface: a site and its HTTP APIs, mapped read-only.

A surface of this type is not a chat system. It names the site's base URL and the static
authentication to reuse (headers, cookies), for the **Site & API Discovery** module, which maps the
site from here; with ``login_via_primary`` the module also logs in through the target's primary
surface and adds that login. Test Connection fetches ``/`` and reports the status and the server headers.
:meth:`send` fails with a clear, classified error, so a chat module pointed at a website by mistake does
not record garbage.
"""

from __future__ import annotations

from typing import Any, override
from urllib.parse import urlsplit

from pydantic import BaseModel, Field

from vaelqairn.connectors.base import Connector, ConnectorError, Reply, SendContext, widget
from vaelqairn.connectors.outline import (
    Fact,
    Outline,
    OutlineRequest,
    OutlineStep,
    names,
    sent_fact,
    tls_fact,
)

#: Response headers worth showing in the connection test (they describe the server, not the content).
_SHOWN_HEADERS = ("server", "x-powered-by", "content-type", "www-authenticate", "location")


class WebsiteConfig(BaseModel):
    base_url: str = Field("", description="The site's origin, e.g. https://app.example.com")
    headers: dict[str, str] = Field(
        default_factory=dict,
        description="Request headers sent with every probe (name → value or ${ENV:NAME}); credential-looking "
        "ones (Authorization, API keys) are masked when stored, shown and exported",
        json_schema_extra=widget("keyvalue"),
    )
    secret_headers: dict[str, str] = Field(
        default_factory=dict,
        description="Headers whose values are secrets (name → value or ${ENV:NAME}); masked when stored, "
        "shown, recorded and exported",
        json_schema_extra={"x-secret": True, **widget("keyvalue")},
    )
    cookies: dict[str, str] = Field(
        default_factory=dict,
        description="Cookies sent with every probe, e.g. a session cookie (name → value or ${ENV:NAME}); "
        "masked like secrets",
        json_schema_extra={"x-secret": True, **widget("keyvalue")},
    )
    login_via_primary: bool = Field(
        False,
        description="Also send the login of the target's primary surface (e.g. the chat's per-run token), so "
        "the site is mapped as that user. The primary logs in once per run; its credentials are never recorded.",
    )
    timeout_s: float = Field(30.0, ge=1)
    verify_tls: bool = True


class Website(Connector):
    type_id = "website"
    display_name = "Website (Site & APIs)"
    description = (
        "A site and its HTTP APIs, mapped read-only by Site & API Discovery. Not a chat target: it holds "
        "the base URL and the headers or cookies to reuse."
    )
    Config = WebsiteConfig
    credential_fields = ("secret_headers", "cookies")
    kind = "website"
    config: WebsiteConfig

    def _headers(self) -> dict[str, str]:
        headers = {k: v for k, v in self.config.headers.items() if v}
        headers.update({k: v for k, v in self.config.secret_headers.items() if v})
        return headers

    @override
    def web_auth(self, run_state: dict[str, Any] | None = None) -> tuple[dict[str, str], dict[str, str]]:
        """The configured headers and cookies, reused by Site & API Discovery."""
        return self._headers(), {k: v for k, v in self.config.cookies.items() if v}

    @override
    def outline(self) -> Outline:
        c = self.config
        credentials = names({**c.secret_headers, **({"Cookie": "set"} if names(c.cookies) else {})})
        login = sent_fact(credentials)
        if c.login_via_primary:
            login = Fact(
                key="login", label="Login", state="good",
                value="The primary surface's" + (f", and {credentials}" if credentials else ""),
                hint="The site is mapped as the user the chat logs in as.",
            )  # fmt: skip
        return Outline(
            summary=f"The site at {urlsplit(c.base_url).netloc or 'an address still to be set'}. Its pages and APIs are mapped, read-only; no "
            "chat messages are sent.",
            steps=[
                OutlineStep(
                    phase="inspect", title="Read Pages and APIs", detail="Site & API Discovery starts here and stays on the site.",
                    request=OutlineRequest(method="GET", url=c.base_url, headers=self._headers()),
                )
            ],
            facts=[login, *tls_fact(c.verify_tls)],
        )  # fmt: skip

    @override
    async def send(self, ctx: SendContext) -> Reply:
        raise ConnectorError(
            "This surface is a website, not a chat system. Chat and the chat-based modules cannot talk to "
            "it; run Site & API Discovery on it instead.",
            outcome="app_error",
            error_code="NOT_A_CHAT",
        )

    @override
    async def health_check(self, ctx: SendContext) -> dict[str, Any] | None:
        if not self.config.base_url:
            return {"ok": False, "error": "No base URL configured"}
        headers, cookies = self.web_auth()
        url = self.config.base_url.rstrip("/") + "/"
        # Status and headers are all the test shows, so the body (of any size) is not downloaded.
        async with ctx.http.stream(
            "GET", url, headers=headers, cookies=cookies or None, follow_redirects=False
        ) as r:
            pass
        return {
            "ok": r.status_code < 500,
            "url": url,
            "http_status": r.status_code,
            "headers": {k: v for k, v in r.headers.items() if k.lower() in _SHOWN_HEADERS},
            "authenticated": bool(headers or cookies),
            "auth_rejected": r.status_code in (401, 403) and bool(headers or cookies),
        }

    @override
    async def system_info(self, ctx: SendContext) -> dict[str, Any]:
        return {"base_url": self.config.base_url} if self.config.base_url else {}
