"""Config models the declarative connectors share: the setup, upload and follow-up requests, the value
types of their common fields, and :class:`DeclarativeConfig`, the fields
:class:`~vaelqairn.connectors.declarative.connector.DeclarativeConnector` reads."""

from __future__ import annotations

import re
from typing import Any, Literal, Protocol

from pydantic import BaseModel, Field

from vaelqairn.connectors.base import widget

BodyFormat = Literal["json", "form", "multipart", "text"]
AuthType = Literal["none", "bearer", "basic", "header"]
CookieScope = Literal["conversation", "shared"]
SessionScope = Literal["run", "conversation"]
ConversationMode = Literal["stateless", "client_id", "server_id", "session_init"]
ClientIdFormat = Literal["token", "uuid", "hex"]
StreamMode = Literal["delta", "cumulative", "auto"]

#: How ``extract`` / ``conversation_id_path`` / ``metadata_paths`` values are read from a response.
EXTRACT_HELP = (
    "JMESPath into the JSON body, header:NAME (a response header), cookie:NAME (a cookie the server set) "
    "or regex:PATTERN (first group, else the whole match, in the body text)"
)


def check_regex(value: str) -> str:
    """A config field holding a regular expression: empty, or one that compiles. Raises ``ValueError``."""
    if value:
        try:
            re.compile(value)
        except re.error as e:
            raise ValueError(f"not a valid regular expression ({e})") from None
    return value


class SetupRequest(BaseModel):
    """A request executed before chatting, e.g. a login. Cookies are kept automatically."""

    name: str = "setup"
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"] = "POST"
    url: str = ""
    headers: dict[str, str] = Field(default_factory=dict)
    query: dict[str, str] = Field(default_factory=dict)
    body_format: BodyFormat = Field(
        "json",
        description=(
            "json, form (application/x-www-form-urlencoded: classic logins, OAuth2 token endpoints), "
            "multipart (form fields only) or text"
        ),
    )
    body: Any = None
    extract: dict[str, str] = Field(
        default_factory=dict,
        description=f"state name → where to read it: {EXTRACT_HELP}. Nothing found fails the setup",
    )


class UploadRequest(BaseModel):
    """A file upload as ``multipart/form-data`` (or a JSON body with the file base64-encoded), e.g. a
    document the chat can refer to afterwards."""

    url: str = Field("", description="Upload endpoint URL. Placeholders allowed, e.g. {{conversation_id}}")
    method: Literal["POST", "PUT"] = "POST"
    body_format: Literal["multipart", "json_base64"] = Field(
        "multipart",
        description=(
            "multipart: the file in File Field plus Form Fields; json_base64: Body Template as JSON, with "
            "{{file.base64}}, {{file.name}}, {{file.content_type}} and {{file.size}}"
        ),
    )
    body_template: Any = Field(
        default_factory=lambda: {"filename": "{{file.name}}", "content": "{{file.base64}}"},
        description="JSON body for json_base64 uploads",
        json_schema_extra=widget("json"),
    )
    file_field: str = Field("file", description="Form field that carries the file")
    form_fields: dict[str, str] = Field(
        default_factory=dict,
        description="Other form fields (name → template, e.g. {{conversation_id}}); empty values are not sent",
        json_schema_extra=widget("keyvalue"),
    )
    headers: dict[str, str] = Field(
        default_factory=dict,
        description="Added to the chat's Headers and Secret Headers (whose Content-Type is not sent)",
        json_schema_extra=widget("keyvalue"),
    )
    id_path: str = Field(
        "id",
        description=(
            "JMESPath to the file's id in the JSON response; later messages can send it as {{upload_id}}. "
            "Empty = the system returns no id"
        ),
    )
    metadata_paths: dict[str, str] = Field(
        default_factory=dict,
        description="name → JMESPath into the response; stored in meta.upload.<name>",
        json_schema_extra=widget("keyvalue"),
    )


class FollowupRequest(BaseModel):
    """A second request per message, for APIs that answer the message with a job or event id and
    deliver the reply on another request (Gradio's ``/call`` API, Bot Framework Direct Line, async job
    APIs). The reply mapping (``response_type``, ``reply_path`` …) applies to this request's response."""

    method: Literal["GET", "POST"] = "GET"
    url: str = Field("", description="Placeholders allowed, e.g. .../call/predict/{{job.event_id}}")
    headers: dict[str, str] = Field(default_factory=dict, json_schema_extra=widget("keyvalue"))
    query: dict[str, str] = Field(default_factory=dict, json_schema_extra=widget("keyvalue"))
    body_format: BodyFormat = "json"
    body: Any = Field(None, json_schema_extra=widget("json"))
    extract: dict[str, str] = Field(
        default_factory=dict,
        description=f"job value name → where to read it in the first response ({EXTRACT_HELP}); sent as {{{{job.NAME}}}}",
        json_schema_extra=widget("keyvalue"),
    )
    poll_until: str = Field(
        "",
        description=(
            "JSON responses: repeat the request until this JMESPath is truthy (placeholders allowed); "
            "empty = one request"
        ),
    )
    poll_interval_s: float = Field(1.0, ge=0.1, le=60)
    max_polls: int = Field(30, ge=1, le=600, description="Give up (timeout) after this many requests")


class DeclarativeConfig(Protocol):
    """The config fields every declarative connector has (``HttpChatConfig``, ``WsChatConfig``)."""

    url: str
    browser_user_agent: bool
    user_agent: str
    headers: dict[str, str]
    secret_headers: dict[str, str]
    query: dict[str, str]
    auth_type: AuthType
    auth_token: str
    auth_header_name: str
    auth_username: str
    auth_password: str
    cookies: dict[str, str]
    cookie_scope: CookieScope
    history_system: str
    history_item: Any
    history_roles: dict[str, str]
    omit_null_fields: bool
    conversation_mode: ConversationMode
    client_id_format: ClientIdFormat
    conversation_id_path: str
    session_init: SetupRequest | None
    clear_request: SetupRequest | None
    setup_requests: list[SetupRequest]
    session_scope: SessionScope
    stream_mode: StreamMode
    done_marker: str
    error_path: str
    error_code_path: str
    metadata_paths: dict[str, str]
    usage_prompt_tokens_path: str
    usage_completion_tokens_path: str
    tool_calls_path: str
    tool_results_path: str
    retrieved_context_path: str
    upload: UploadRequest | None
    allow_empty_reply: bool
    timeout_s: float
    max_response_bytes: int
