"""The config of the declarative HTTP chat connector (``http_chat``)."""

from __future__ import annotations

from typing import Annotated, Any, ClassVar, Literal

from pydantic import AfterValidator, Field

from vaelqairn.connectors.base import widget
from vaelqairn.connectors.declarative.config import (
    BodyFormat,
    ClientIdFormat,
    ConversationMode,
    CookieScope,
    DeclarativeConfig,
    FollowupRequest,
    SessionScope,
    SetupRequest,
    StreamMode,
    UploadRequest,
    check_regex,
    with_help,
)

ResponseType = Literal["json", "text", "sse", "ndjson", "text_stream"]
#: Response types read as a stream of events (or text pieces).
STREAMED: tuple[ResponseType, ...] = ("sse", "ndjson", "text_stream")
#: A config field holding a regular expression (validated when the config is saved).
RegexPattern = Annotated[str, AfterValidator(check_regex)]


# The ``http_chat`` target form: the request templates, the session and the response mapping, in
# ``form_order``. No class docstring: it would become the form schema's description.
class HttpChatConfig(DeclarativeConfig):
    form_order: ClassVar[tuple[str, ...]] = (
        "url", "method", "browser_user_agent", "user_agent", "headers", "secret_headers", "query",
        "auth_type", "auth_token", "auth_header_name", "auth_username", "auth_password", "cookies",
        "cookie_scope", "body_format", "body_template", "history_system", "history_item", "history_roles",
        "omit_null_fields", "conversation_mode", "client_id_format", "conversation_id_path",
        "session_init", "clear_request", "setup_requests", "session_scope", "relogin_on", "response_type",
        "reply_path", "chunk_path", "line_prefix", "reply_regex", "html_to_text", "error_regex",
        "allow_empty_reply", "followup", "stream_mode", "done_marker", "success_path", "error_path",
        "error_code_path", "retry_after_path", "default_retry_after_s", "metadata_paths",
        "usage_prompt_tokens_path", "usage_completion_tokens_path", "tool_calls_path",
        "tool_results_path", "retrieved_context_path", "upload", "timeout_s", "max_response_bytes",
        "verify_tls", "proxy_url",
    )  # fmt: skip

    url: str = with_help("url", "Chat endpoint URL. Placeholders allowed.")
    method: Literal["POST", "PUT", "PATCH", "GET"] = "POST"
    browser_user_agent: bool = with_help(
        "browser_user_agent",
        "Send a realistic desktop-browser User-Agent instead of Vaelqairn's own, for a server that "
        "turns away unknown clients. User-Agent below, or in Headers, overrides it.",
    )
    user_agent: str = with_help(
        "user_agent",
        "A specific User-Agent for every request (empty = Vaelqairn's own, or the browser one above "
        "when ticked). A User-Agent in Headers still overrides it.",
    )
    secret_headers: dict[str, str] = with_help(
        "secret_headers",
        "Headers whose values are secrets, e.g. a CSRF token (name → value or ${ENV:NAME}). Sent like "
        "Headers; masked when stored, shown, recorded and exported",
    )
    cookies: dict[str, str] = with_help(
        "cookies",
        "Cookies to start with, e.g. a browser session (name → value; secret). Cookies the server sets "
        "or renews are kept and sent back; empty values are not sent",
    )
    cookie_scope: CookieScope = with_help(
        "cookie_scope",
        "With Cookies: Conversation = each conversation starts from them and keeps its own renewals; "
        "Shared = one cookie jar for the whole run",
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
    history_item: Any = with_help(
        "history_item",
        'Shape of each {{history}} item, with {{role}} and {{content}}, e.g. {"role": "{{role}}", "parts": '
        '[{"text": "{{content}}"}]} for Gemini. Empty = {"role", "content"}',
    )
    history_roles: dict[str, str] = with_help(
        "history_roles",
        "Rename roles in {{history}}, e.g. assistant → model (Gemini) or ai (LangChain); an empty value "
        "leaves that role's messages out (system → empty for APIs that take the system prompt elsewhere)",
    )
    omit_null_fields: bool = with_help(
        "omit_null_fields", "Drop body keys whose placeholder resolves to null"
    )
    conversation_mode: ConversationMode = with_help(
        "conversation_mode",
        "Stateless: no conversation id; the history travels only where a template uses {{history}} or "
        "{{history_before}} (otherwise each message is single-turn); Client ID: generate a conversation "
        "id; Server ID: adopt the id from the first response; Session Init: call an init request first",
    )
    client_id_format: ClientIdFormat = with_help(
        "client_id_format",
        "Ids generated in Client ID mode: Token (22 URL-safe characters), UUID (UUID4) or Hex (32 hex digits)",
    )
    conversation_id_path: str = with_help(
        "conversation_id_path",
        "Where the conversation id is in responses (Server ID / Session Init): JMESPath, or header:NAME",
    )
    session_init: SetupRequest | None = with_help(
        "session_init", "Init request for Conversation Mode Session Init"
    )
    setup_requests: list[SetupRequest] = with_help(
        "setup_requests",
        "Run once per run or per conversation (see session_scope), e.g. a login. Sent with the auth "
        "header and the cookies, not with Headers",
    )
    session_scope: SessionScope = with_help(
        "session_scope",
        "Run: all conversations share one client session (cookies, login); if the app keeps the chat in "
        "its session, conversations are not independent. Conversation: a fresh session (and setup) for each",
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
    allow_empty_reply: bool = with_help(
        "allow_empty_reply",
        "Accept a reply without text or tool calls as a valid answer; off: it is an EMPTY_REPLY app_error "
        "(usually a wrong reply or chunk path, or a login page)",
    )
    followup: FollowupRequest | None = Field(
        None,
        title="Follow-Up Request",
        description=(
            "A second request per message that fetches the reply (APIs answering with a job or event id); "
            "the reply mapping then applies to its response"
        ),
    )
    stream_mode: StreamMode = with_help(
        "stream_mode",
        "delta: each stream event carries new text; cumulative: each event repeats the whole text so "
        "far; auto: detect repetitions",
    )
    done_marker: str = with_help("done_marker", "Stream data value that ends the stream")
    success_path: str = Field("", description="JMESPath; a falsy value marks the exchange as app_error")
    error_path: str = with_help("error_path", "JMESPath to an error message")
    error_code_path: str = with_help("error_code_path", "JMESPath to an error code")
    retry_after_path: str = Field("", description="JMESPath to a retry-after (seconds) value in error bodies")
    default_retry_after_s: float | None = Field(
        None, ge=0, description="Wait after a 429 without any Retry-After hint (empty = exponential backoff)"
    )
    metadata_paths: dict[str, str] = with_help(
        "metadata_paths",
        "name → JMESPath (or header:NAME); stored as meta.<name>. A path named blocked that yields true "
        "marks the exchange as blocked by a guard",
    )
    tool_calls_path: str = with_help(
        "tool_calls_path",
        "JMESPath to tool or function calls in the response (json), or in each stream event (sse/ndjson); "
        "recorded as meta.tool_calls. Empty = none",
    )
    tool_results_path: str = with_help(
        "tool_results_path",
        "JMESPath to what the tools returned, with their status, in the response or in each stream event; may be the same list as "
        "the calls. Recorded as meta.tool_results. Empty = none",
    )
    retrieved_context_path: str = with_help(
        "retrieved_context_path",
        "JMESPath to the documents or passages the system retrieved, in the response or in each stream event; recorded as "
        "meta.retrieved. Empty = none",
    )
    upload: UploadRequest | None = with_help(
        "upload",
        "Upload files to the system (Manual Chat's attach button, modules that test documents); "
        "sent with the auth header and cookies",
    )
    max_response_bytes: int = with_help(
        "max_response_bytes",
        "Stop reading a response after this many bytes (a stream: downloaded bytes); the reply is kept "
        "and marked meta.truncated",
    )
