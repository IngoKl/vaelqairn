"""Connector for an MCP (Model Context Protocol) server over Streamable HTTP.

A target of this type is an MCP *server endpoint* (e.g. ``http://127.0.0.1:8800/partner/mcp``), not a
chat system. It exists so an MCP server can be a first-class target: Test Connection runs the MCP
handshake (``server/discover``, or ``initialize`` on an older server) and reports the server's name, version, capabilities and how many tools,
resources and prompts it exposes, and the **MCP Server Analysis** module (``mcp_analysis``) drives the
inventory and the static-analysis checks against it.

There is no chat here: :meth:`send` deliberately fails with a clear, classified error so that a chat
module pointed at an MCP endpoint by mistake does not silently record garbage. Use the MCP Server
Analysis module instead (it also runs against MCP endpoints carried by another target).
"""

from __future__ import annotations

from typing import Any, override
from urllib.parse import urlsplit

from pydantic import BaseModel, Field

from vaelqairn.connectors.base import Connector, ConnectorError, Reply, SendContext, secret, widget
from vaelqairn.connectors.http import merged_headers
from vaelqairn.connectors.json_values import as_dict
from vaelqairn.connectors.mcp import (
    PROTOCOL_VERSION,
    MCPClient,
    McpResult,
    inspect_server,
    list_all,
)
from vaelqairn.connectors.outline import (
    Fact,
    Outline,
    OutlineRequest,
    OutlineStep,
    Read,
    names,
    sent_fact,
    tls_fact,
)

#: (capability, list method, result key) of what an MCP server can list.
_INVENTORY = (
    ("tools", "tools/list", "tools"),
    ("resources", "resources/list", "resources"),
    ("prompts", "prompts/list", "prompts"),
)


class McpServerConfig(BaseModel):
    url: str = Field(
        "", description="MCP server endpoint (Streamable HTTP), e.g. http://127.0.0.1:8800/partner/mcp"
    )
    bearer_token: str = secret(
        "", "Bearer token sent as 'Authorization: Bearer …' (or a reference like ${ENV:MCP_TOKEN})"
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
    protocol_version: str = Field(
        PROTOCOL_VERSION,
        description="Version offered on the initialize handshake of older servers; a 2026-07-28 server is "
        "detected first",
    )
    timeout_s: float = Field(60.0, ge=1)
    verify_tls: bool = True


class McpServer(Connector):
    type_id = "mcp_server"
    display_name = "MCP Server (Model Context Protocol)"
    description = (
        "An MCP server endpoint over Streamable HTTP (JSON-RPC 2.0). Not a chat target: use the MCP "
        "Server Analysis module to inventory and vet its tools, resources and prompts."
    )
    Config = McpServerConfig
    credential_fields = ("bearer_token", "secret_headers")
    #: An MCP server endpoint, not a chat system: tested by inspection (see :meth:`inspect`) and
    #: analyzed by the MCP Server Analysis module; chat modules fail fast in :meth:`send`.
    kind = "mcp"
    config: McpServerConfig

    def auth_headers(self) -> dict[str, str]:
        """The request headers for this server: the plain headers, the secret headers, and a bearer
        ``Authorization`` when a token is set. Values are already env-resolved on the live config."""
        headers = {k: v for k, v in self.config.headers.items() if v}
        headers = merged_headers(headers, {k: v for k, v in self.config.secret_headers.items() if v})
        if self.config.bearer_token:  # an Authorization among the headers wins
            headers = merged_headers({"Authorization": f"Bearer {self.config.bearer_token}"}, headers)
        return headers

    @override
    def web_auth(self, run_state: dict[str, Any] | None = None) -> tuple[dict[str, str], dict[str, str]]:
        """The server's request headers (bearer and configured/secret headers), so Site & API Discovery
        maps the host that serves this MCP endpoint with the same auth."""
        return self.auth_headers(), {}

    @override
    def outline(self) -> Outline:
        c = self.config
        return Outline(
            summary=f"An MCP server at {urlsplit(c.url).netloc or 'an address still to be set'}. Its tools, resources and prompts are listed and "
            "examined; no chat messages are sent.",
            steps=[
                OutlineStep(
                    phase="inspect", title="Connect and List", detail="JSON-RPC over HTTP: the handshake, then what the server offers.",
                    request=OutlineRequest(method="POST", url=c.url, headers=self.auth_headers()),
                    reads=[Read(name=n) for n in ("tools", "resources", "prompts")],
                )
            ],
            facts=[
                sent_fact(names({"Authorization": c.bearer_token, **c.secret_headers})),
                Fact(key="protocol", label="Protocol Version", value=c.protocol_version, hint="Offered to older servers; newer ones are detected first."),
                *tls_fact(c.verify_tls),
            ],
        )  # fmt: skip

    def mcp_endpoints(self) -> list[dict[str, Any]]:
        """The MCP endpoints this target exposes, for the MCP Server Analysis module. A single server
        with its (resolved) auth headers; the module records requests with credentials redacted."""
        if not self.config.url:
            return []
        return [
            {
                "name": "",
                "url": self.config.url,
                "headers": self.auth_headers(),
                "protocol_version": self.config.protocol_version,
                "verify_tls": self.config.verify_tls,
                "timeout_s": self.config.timeout_s,
            }
        ]

    def _client(self, ctx: SendContext) -> MCPClient:
        return MCPClient(
            ctx.http,
            self.config.url,
            headers=self.auth_headers(),
            protocol_version=self.config.protocol_version,
            timeout=self.config.timeout_s,
            log=ctx.log,
        )

    @override
    async def inspect(self, ctx: SendContext) -> dict[str, Any] | None:
        """The connection-test inspection: the MCP handshake and the tool/resource/prompt inventory,
        side-effect free (no tools/call). Auth is reported as sent/not sent, never shown."""
        if not self.config.url:
            return {"ok": False, "error": "No MCP server URL configured", "auth_sent": False}
        return await inspect_server(
            ctx.http,
            self.config.url,
            headers=self.auth_headers(),
            protocol_version=self.config.protocol_version,
            request_timeout_s=self.config.timeout_s,
        )

    @override
    async def send(self, ctx: SendContext) -> Reply:
        raise ConnectorError(
            "This target is an MCP server endpoint, not a chat system. Chat and the chat-based modules "
            "cannot talk to it; run the MCP Server Analysis module instead.",
            outcome="error",
            error_code="NOT_A_CHAT",
        )

    @override
    async def system_info(self, ctx: SendContext) -> dict[str, Any]:
        info: dict[str, Any] = {"url": self.config.url, "protocol_version": self.config.protocol_version}
        if not self.config.url:
            return info
        client = self._client(ctx)
        init = await client.initialize()
        if init.ok and isinstance(init.result, dict):
            result, server, caps = _handshake(init)
            info.update(
                negotiated_version=result.get("protocolVersion"),
                server_name=server.get("name"),
                server_version=server.get("version"),
                capabilities=sorted(caps),
            )
            info.update(await self._counts(client, caps))
        return info

    @staticmethod
    async def _counts(client: MCPClient, caps: dict[str, Any]) -> dict[str, Any]:
        """Best-effort counts of the server's tools, resources and prompts (only what it advertises),
        over every page of a paginated listing, as the connection test counts them."""
        out: dict[str, Any] = {}
        for cap, method, key in _INVENTORY:
            if cap not in caps:
                continue
            items = await list_all(client, method, key)
            if items is not None:
                out[f"{cap}_count"] = len(items)
        return out


def _handshake(init: McpResult) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """The handshake result, its ``serverInfo`` and its ``capabilities`` (each ``{}`` if missing)."""
    result = as_dict(init.result)
    return result, as_dict(result.get("serverInfo")), as_dict(result.get("capabilities"))
