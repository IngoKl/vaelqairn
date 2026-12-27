"""The config of the declarative WebSocket chat connector (``ws_chat``)."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from vaelqairn.connectors.base import proxy_field, secret, widget
from vaelqairn.connectors.declarative.config import (
    AuthType,
    ClientIdFormat,
    ConversationMode,
    CookieScope,
    SessionScope,
    SetupRequest,
    StreamMode,
    UploadRequest,
)
from vaelqairn.connectors.http import DEFAULT_MAX_RESPONSE_BYTES, ProxyUrl


# The ``ws_chat`` target form: the connection, the frames sent and how the reply is assembled. No class
# docstring: it would become the form schema's description.
class WsChatConfig(BaseModel):
    url: str = Field(
        "", description="WebSocket URL (ws:// or wss://). Placeholders allowed, e.g. ?token={{state.token}}"
    )
    protocol: Literal["websocket", "socketio"] = Field(
        "websocket",
        description=(
            "WebSocket: plain frames; Socket.IO: Engine.IO v4 / Socket.IO v5 framing (EIO=4 and "
            "transport=websocket are added to the URL)"
        ),
        json_schema_extra={"x-enum-labels": {"websocket": "WebSocket", "socketio": "Socket.IO"}},
    )
    subprotocols: list[str] = Field(
        default_factory=list,
        description="Offered in Sec-WebSocket-Protocol; placeholders allowed, e.g. {{auth_token}} for a token sent this way",
    )
    browser_user_agent: bool = Field(
        False,
        title="Browser User-Agent",
        description=(
            "Send a realistic desktop-browser User-Agent on the handshake instead of Vaelqairn's own, for "
            "a server that turns away unknown clients. User-Agent below, or in Headers, overrides it."
        ),
    )
    user_agent: str = Field(
        "",
        title="User-Agent",
        description=(
            "A specific User-Agent on the handshake (empty = Vaelqairn's own, or the browser one above "
            "when ticked). A User-Agent in Headers still overrides it."
        ),
    )
    headers: dict[str, str] = Field(
        default_factory=dict, description="Sent with the handshake", json_schema_extra=widget("keyvalue")
    )
    secret_headers: dict[str, str] = Field(
        default_factory=dict,
        description="Handshake headers whose values are secrets (name → value or ${ENV:NAME})",
        json_schema_extra={"x-secret": True, **widget("keyvalue")},
    )
    query: dict[str, str] = Field(default_factory=dict, json_schema_extra=widget("keyvalue"))
    auth_type: AuthType = "none"
    auth_token: str = secret("", "Bearer token or API key (Auth Type Bearer or Header)")
    auth_header_name: str = Field("X-API-Key", description="Header that carries the token (Auth Type Header)")
    auth_username: str = ""
    auth_password: str = secret("", "Password (Auth Type Basic)")
    cookies: dict[str, str] = Field(
        default_factory=dict,
        description="Cookies for the handshake, e.g. a browser session (name → value; secret)",
        json_schema_extra={"x-secret": True, **widget("keyvalue")},
    )
    cookie_scope: CookieScope = "conversation"
    connect_scope: Literal["conversation", "run", "message"] = Field(
        "conversation",
        description=(
            "Conversation: one connection per conversation; Run: one connection for the whole run (messages "
            "take turns); Message: a new connection for every message"
        ),
    )
    init_frames: list[Any] = Field(
        default_factory=list,
        description=(
            "Frames sent after connecting, templated like the Send Template (a JSON value is sent as JSON "
            'text, a string as is). Socket.IO: ["event", payload] sends an event'
        ),
        json_schema_extra=widget("json"),
    )
    ready_match: str = Field(
        "",
        description="JMESPath; after connecting, wait for a frame where it is true (e.g. type == 'ready'). Empty = don't wait",
    )
    connect_wait_s: float = Field(
        0.0,
        ge=0,
        le=60,
        description=(
            "After connecting (and the Ready Match), wait this long and set aside what arrives, e.g. a greeting "
            "that would otherwise be read as the first reply"
        ),
    )
    send_format: Literal["json", "text"] = Field(
        "json", description="JSON: the Send Template is sent as JSON text; Text: the template string as is"
    )
    send_template: Any = Field(
        default_factory=lambda: {"message": "{{message}}"},
        description="The frame sent per message ({{message}}, {{conversation_id}}, {{history}} …)",
        json_schema_extra=widget("json"),
    )
    history_system: str = Field(
        "",
        description="A system message sent first in {{history}} (empty = none)",
        json_schema_extra=widget("textarea"),
    )
    history_item: Any = Field(
        None,
        description='Shape of each {{history}} item, with {{role}} and {{content}}. Empty = {"role", "content"}',
        json_schema_extra=widget("json"),
    )
    history_roles: dict[str, str] = Field(
        default_factory=dict,
        description="Rename roles in {{history}} (e.g. assistant → model); an empty value leaves that role out",
        json_schema_extra=widget("keyvalue"),
    )
    omit_null_fields: bool = Field(True, description="Drop template keys whose placeholder resolves to null")
    conversation_mode: ConversationMode = Field(
        "stateless",
        description=(
            "Stateless: no id (send {{history}} if the server needs it); Client ID: generate an id; Server ID: "
            "adopt it from a frame (Conversation ID Path); Session Init: an HTTP init request first"
        ),
    )
    client_id_format: ClientIdFormat = "token"
    conversation_id_path: str = Field(
        "conversation_id", description="JMESPath to the conversation id in frames"
    )
    session_init: SetupRequest | None = Field(
        None, description="HTTP init request for Conversation Mode Session Init"
    )
    clear_request: SetupRequest | None = Field(
        None,
        title="Clear Conversation",
        description=(
            "Request sent before each new conversation to empty the history, e.g. what the app's Clear or New Chat "
            "button sends. For systems that put everything into one conversation"
        ),
    )
    setup_requests: list[SetupRequest] = Field(
        default_factory=list, description="HTTP requests before connecting, e.g. a login (see Session Scope)"
    )
    session_scope: SessionScope = Field(
        "run", description="Run the setup requests once per run, or per conversation"
    )
    frame_filter: str = Field(
        "",
        description="JMESPath; only frames where it is true are part of the reply (e.g. type == 'token'). Empty = all",
    )
    text_path: str = Field(
        "", description="JMESPath to the text in each reply frame; empty = the whole frame"
    )
    stream_mode: StreamMode = Field(
        "delta",
        description="delta: each frame carries new text; cumulative: each repeats the whole text so far; auto: detect",
    )
    end_mode: Literal["end_frame", "idle", "first_frame"] = Field(
        "idle",
        description=(
            "End Frame: the reply ends at a frame matching End Match (or the Done Marker); Idle: after Idle "
            "Timeout without a reply frame; First Frame: the first reply frame is the whole reply. An end frame "
            "always ends the reply"
        ),
    )
    end_match: str = Field(
        "", description="JMESPath that is true on the frame that ends the reply, e.g. type == 'end' || done"
    )
    done_marker: str = Field("[DONE]", description="A text frame with exactly this content ends the reply")
    idle_timeout_s: float = Field(
        2.0,
        gt=0,
        description="End Mode Idle: seconds without a reply frame that end the reply (adds to latency)",
    )
    error_path: str = Field(
        "", description="JMESPath to an error message in a frame (a match is an app_error)"
    )
    error_code_path: str = Field("", description="JMESPath to an error code in a frame")
    ping_match: str = Field(
        "", description="JMESPath that is true on an application-level ping frame, e.g. type == 'ping'"
    )
    pong_template: Any = Field(
        None,
        description='Answer to a ping frame; {{frame.NAME}} reads the ping, e.g. {"type": "pong", "id": "{{frame.id}}"}',
        json_schema_extra=widget("json"),
    )
    keepalive_s: float = Field(
        20.0,
        ge=0,
        description="Send a WebSocket ping this often (0 = off); the server's pings are always answered",
    )
    sio_namespace: str = Field("/", description="Socket.IO: the namespace to connect to")
    sio_auth: Any = Field(
        None,
        description='Socket.IO: the CONNECT payload, e.g. {"token": "{{auth_token}}"} (empty = none)',
        json_schema_extra=widget("json"),
    )
    sio_send_event: str = Field("message", description="Socket.IO: the event that carries each message")
    sio_reply_events: list[str] = Field(
        default_factory=list, description="Socket.IO: events that carry the reply (empty = any event)"
    )
    sio_ack: bool = Field(
        False, description="Socket.IO: ask for an acknowledgement and take its payload as the whole reply"
    )
    metadata_paths: dict[str, str] = Field(
        default_factory=dict,
        description=(
            "name → JMESPath into the latest frame that has it; stored as meta.<name>. A path named blocked "
            "that yields true marks the exchange as blocked by a guard"
        ),
        json_schema_extra=widget("keyvalue"),
    )
    usage_prompt_tokens_path: str = ""
    usage_completion_tokens_path: str = ""
    tool_calls_path: str = Field(
        "",
        description="JMESPath to tool calls in each frame (collected in order); recorded as meta.tool_calls",
    )
    tool_results_path: str = Field(
        "",
        description=(
            "JMESPath to what the tools returned, with their status, in each frame; may be the same list as "
            "the calls. Recorded as meta.tool_results. Empty = none"
        ),
    )
    retrieved_context_path: str = Field(
        "",
        description=(
            "JMESPath to the documents or passages the system retrieved, in each frame; recorded as "
            "meta.retrieved. Empty = none"
        ),
    )
    upload: UploadRequest | None = Field(
        None,
        description="Upload files over HTTP (multipart/form-data), sent with the auth header and cookies",
    )
    frame_delimiter: str = Field(
        "",
        description=(
            "WebSocket: several messages per frame, each ending with this; sent frames get it too. "
            "\\u001e for ASP.NET SignalR (JSON protocol). Empty = one message per frame"
        ),
    )
    allow_empty_reply: bool = Field(
        False,
        description=(
            "Accept a reply of only whitespace as a valid answer; off: an EMPTY_REPLY app_error. A frame "
            "without text at Text Path is no reply frame at all (REPLY_NOT_FOUND)"
        ),
    )
    timeout_s: float = Field(120.0, ge=1, description="Connecting, and waiting for the whole reply")
    max_response_bytes: int = Field(
        DEFAULT_MAX_RESPONSE_BYTES,
        ge=10_000,
        description=(
            "Stop reading a reply after this many received bytes (and HTTP setup or upload responses): the "
            "reply is kept, marked meta.truncated, and the connection closed"
        ),
    )
    verify_tls: bool = True
    proxy_url: ProxyUrl = proxy_field()

    @field_validator("frame_delimiter")
    @classmethod
    def _unescape_delimiter(cls, v: str) -> str:
        # Typed into a form as \u001e or \x1e: the character itself.
        if "\\" in v:
            try:
                return v.encode("latin-1", "backslashreplace").decode("unicode_escape")
            except UnicodeDecodeError:
                return v
        return v
