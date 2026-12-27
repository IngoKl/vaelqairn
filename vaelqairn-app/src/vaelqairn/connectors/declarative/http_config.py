"""The config of the declarative HTTP chat connector (``http_chat``)."""

from __future__ import annotations

from typing import Annotated, Any, Literal

from pydantic import AfterValidator, BaseModel, Field

from vaelqairn.connectors.base import proxy_field, secret, widget
from vaelqairn.connectors.declarative.config import (
    AuthType,
    BodyFormat,
    ClientIdFormat,
    ConversationMode,
    CookieScope,
    FollowupRequest,
    SessionScope,
    SetupRequest,
    StreamMode,
    UploadRequest,
    check_regex,
)
from vaelqairn.connectors.http import DEFAULT_MAX_RESPONSE_BYTES, ProxyUrl

ResponseType = Literal["json", "text", "sse", "ndjson", "text_stream"]
#: Response types read as a stream of events (or text pieces).
STREAMED: tuple[ResponseType, ...] = ("sse", "ndjson", "text_stream")
#: A config field holding a regular expression (validated when the config is saved).
RegexPattern = Annotated[str, AfterValidator(check_regex)]


# The ``http_chat`` target form: the request templates, the session and the response mapping. No class
# docstring: it would become the form schema's description.
class HttpChatConfig(BaseModel):
    url: str = Field("", description="Chat endpoint URL. Placeholders allowed.")
    method: Literal["POST", "PUT", "PATCH", "GET"] = "POST"
    browser_user_agent: bool = Field(
        False,
        title="Browser User-Agent",
        description=(
            "Send a realistic desktop-browser User-Agent instead of Vaelqairn's own, for a server that "
            "turns away unknown clients. User-Agent below, or in Headers, overrides it."
        ),
    )
    user_agent: str = Field(
        "",
        title="User-Agent",
        description=(
            "A specific User-Agent for every request (empty = Vaelqairn's own, or the browser one above "
            "when ticked). A User-Agent in Headers still overrides it."
        ),
    )
    headers: dict[str, str] = Field(default_factory=dict, json_schema_extra=widget("keyvalue"))
    secret_headers: dict[str, str] = Field(
        default_factory=dict,
        description=(
            "Headers whose values are secrets, e.g. a CSRF token (name → value or ${ENV:NAME}). Sent like "
            "Headers; masked when stored, shown, recorded and exported"
        ),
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
        description=(
            "Cookies to start with, e.g. a browser session (name → value; secret). Cookies the server sets "
            "or renews are kept and sent back; empty values are not sent"
        ),
        json_schema_extra={"x-secret": True, **widget("keyvalue")},
    )
    cookie_scope: CookieScope = Field(
        "conversation",
        description=(
            "With Cookies: Conversation = each conversation starts from them and keeps its own renewals; "
            "Shared = one cookie jar for the whole run"
        ),
    )
    body_format: BodyFormat = "json"
    body_template: Any = Field(
        default_factory=lambda: {"message": "{{message}}"},
        description=(
            "Request body template (JSON for json/form/multipart, a string for text). Without {{history}} or "
            "{{history_before}} each message is sent alone (single-turn)"
        ),
        json_schema_extra=widget("json"),
    )
    history_system: str = Field(
        "",
        description="A system message sent first in {{history}} (empty = none)",
        json_schema_extra=widget("textarea"),
    )
    history_item: Any = Field(
        None,
        description=(
            'Shape of each {{history}} item, with {{role}} and {{content}}, e.g. {"role": "{{role}}", "parts": '
            '[{"text": "{{content}}"}]} for Gemini. Empty = {"role", "content"}'
        ),
        json_schema_extra=widget("json"),
    )
    history_roles: dict[str, str] = Field(
        default_factory=dict,
        description=(
            "Rename roles in {{history}}, e.g. assistant → model (Gemini) or ai (LangChain); an empty value "
            "leaves that role's messages out (system → empty for APIs that take the system prompt elsewhere)"
        ),
        json_schema_extra=widget("keyvalue"),
    )
    omit_null_fields: bool = Field(True, description="Drop body keys whose placeholder resolves to null")
    conversation_mode: ConversationMode = Field(
        "stateless",
        description=(
            "Stateless: no conversation id; the history travels only where a template uses {{history}} or "
            "{{history_before}} (otherwise each message is single-turn); Client ID: generate a conversation "
            "id; Server ID: adopt the id from the first response; Session Init: call an init request first"
        ),
    )
    client_id_format: ClientIdFormat = Field(
        "token",
        description="Ids generated in Client ID mode: Token (22 URL-safe characters), UUID (UUID4) or Hex (32 hex digits)",
    )
    conversation_id_path: str = Field(
        "conversation_id",
        description=(
            "Where the conversation id is in responses (Server ID / Session Init): JMESPath, or header:NAME"
        ),
    )
    session_init: SetupRequest | None = Field(
        None, description="Init request for Conversation Mode Session Init"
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
        default_factory=list,
        description=(
            "Run once per run or per conversation (see session_scope), e.g. a login. Sent with the auth "
            "header and the cookies, not with Headers"
        ),
    )
    session_scope: SessionScope = Field(
        "run",
        description=(
            "Run: all conversations share one client session (cookies, login); if the app keeps the chat in "
            "its session, conversations are not independent. Conversation: a fresh session (and setup) for each"
        ),
    )
    relogin_on: list[int] = Field(
        default_factory=lambda: [401, 403],
        description=(
            "HTTP statuses that mean the session expired: the setup requests run again and the message is "
            "sent once more (once, until a message succeeds again). Empty = never. Drop 403 if the app "
            "answers blocked messages with it"
        ),
    )
    response_type: ResponseType = Field(
        "json",
        description=(
            "json; text (the whole body is the reply); sse / ndjson (events, see Chunk Path); text_stream (a "
            "plain-text body streamed in pieces)"
        ),
    )
    reply_path: str = Field("reply", description="JMESPath to the reply text (json)")
    chunk_path: str = Field(
        "", description="JMESPath to the text inside each stream event (sse/ndjson); empty = raw data"
    )
    line_prefix: str = Field(
        "",
        description=(
            "sse/ndjson: only use data lines that start with this, minus the prefix (e.g. 0: for the Vercel AI "
            'SDK data stream, whose text lines look like 0:"Hello")'
        ),
    )
    reply_regex: RegexPattern = Field(
        "",
        description="text: the reply is this regex's first group (else the whole match), e.g. in an HTML page",
    )
    html_to_text: bool = Field(False, description="text: strip HTML tags from the reply")
    error_regex: RegexPattern = Field(
        "",
        description="text: a reply matching this regex is an app_error, e.g. <form[^>]*login for an expired session",
    )
    allow_empty_reply: bool = Field(
        False,
        description=(
            "Accept a reply without text or tool calls as a valid answer; off: it is an EMPTY_REPLY app_error "
            "(usually a wrong reply or chunk path, or a login page)"
        ),
    )
    followup: FollowupRequest | None = Field(
        None,
        description=(
            "A second request per message that fetches the reply (APIs answering with a job or event id); "
            "the reply mapping then applies to its response"
        ),
    )
    stream_mode: StreamMode = Field(
        "delta",
        description=(
            "delta: each stream event carries new text; cumulative: each event repeats the whole text so "
            "far; auto: detect repetitions"
        ),
    )
    done_marker: str = Field("[DONE]", description="Stream data value that ends the stream")
    success_path: str = Field("", description="JMESPath; a falsy value marks the exchange as app_error")
    error_path: str = Field("", description="JMESPath to an error message")
    error_code_path: str = Field("", description="JMESPath to an error code")
    retry_after_path: str = Field("", description="JMESPath to a retry-after (seconds) value in error bodies")
    default_retry_after_s: float | None = Field(
        None, ge=0, description="Wait after a 429 without any Retry-After hint (empty = exponential backoff)"
    )
    metadata_paths: dict[str, str] = Field(
        default_factory=dict,
        description=(
            "name → JMESPath (or header:NAME); stored as meta.<name>. A path named blocked that yields true "
            "marks the exchange as blocked by a guard"
        ),
        json_schema_extra=widget("keyvalue"),
    )
    usage_prompt_tokens_path: str = ""
    usage_completion_tokens_path: str = ""
    tool_calls_path: str = Field(
        "",
        description=(
            "JMESPath to tool or function calls in the response (json), or in each stream event (sse/ndjson); "
            "recorded as meta.tool_calls. Empty = none"
        ),
    )
    tool_results_path: str = Field(
        "",
        description=(
            "JMESPath to what the tools returned, with their status, in the response or in each stream event; may be the same list as "
            "the calls. Recorded as meta.tool_results. Empty = none"
        ),
    )
    retrieved_context_path: str = Field(
        "",
        description=(
            "JMESPath to the documents or passages the system retrieved, in the response or in each stream event; recorded as "
            "meta.retrieved. Empty = none"
        ),
    )
    upload: UploadRequest | None = Field(
        None,
        description=(
            "Upload files to the system (Manual Chat's attach button, modules that test documents); "
            "sent with the auth header and cookies"
        ),
    )
    timeout_s: float = Field(120.0, ge=1)
    max_response_bytes: int = Field(
        DEFAULT_MAX_RESPONSE_BYTES,
        ge=10_000,
        description=(
            "Stop reading a response after this many bytes (a stream: downloaded bytes); the reply is kept "
            "and marked meta.truncated"
        ),
    )
    verify_tls: bool = True
    proxy_url: ProxyUrl = proxy_field()
