"""Config models the declarative connectors share: the setup, upload and follow-up requests, and
:class:`DeclarativeConfig`, the base of ``HttpChatConfig`` and ``WsChatConfig`` with the fields
:class:`~vaelqairn.connectors.declarative.connector.DeclarativeConnector` reads."""

from __future__ import annotations

import re
from collections.abc import Iterator
from copy import copy
from dataclasses import dataclass
from typing import Any, ClassVar, Literal, override

from pydantic import BaseModel, ConfigDict, Field

from vaelqairn.connectors.base import proxy_field, secret, widget
from vaelqairn.connectors.http import DEFAULT_MAX_RESPONSE_BYTES, ProxyUrl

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
    headers: dict[str, str] = Field(
        default_factory=dict,
        description="Added to the target's Headers, or replacing those of the same name; empty leaves one out",
        json_schema_extra=widget("keyvalue"),
    )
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


class NextMessageRequest(BaseModel):
    """How the messages after a conversation's first are sent, for systems that take them with another request: the
    first message creates the conversation (``POST /threads``), the next ones are added to it
    (``POST /threads/{id}/messages``). Headers, auth and the reply mapping are the target's."""

    method: Literal["POST", "PUT", "PATCH", "GET"] = "POST"
    url: str = Field("", description="Placeholders allowed, e.g. .../threads/{{conversation_id}}/messages")
    headers: dict[str, str] = Field(
        default_factory=dict,
        description="Added to the target's Headers, or replacing those of the same name; empty leaves one out",
        json_schema_extra=widget("keyvalue"),
    )
    query: dict[str, str] = Field(default_factory=dict, json_schema_extra=widget("keyvalue"))
    body_format: BodyFormat = "json"
    body: Any = Field(
        None,
        description="Body template, with {{message}} and what Remember keeps ({{remembered.NAME}})",
        json_schema_extra=widget("json"),
    )
    followup: FollowupRequest | None = Field(
        None,
        title="Follow-Up Request",
        description="The request that fetches the reply to such a message, when it does not come with the answer",
    )


@dataclass(frozen=True)
class FormGroup:
    """Settings the target form shows together, under a heading. An outline's facts name the group that sets
    them by its ``id`` (:class:`vaelqairn.connectors.outline.Fact`)."""

    id: str
    title: str
    help: str
    fields: tuple[str, ...]
    #: Shown open; the others open when one of their fields is not at its default.
    open: bool = False


def _in_form_order(schema: dict[str, Any], model: type[DeclarativeConfig]) -> None:
    """Lists the form schema's properties in the order of the model's ``form_groups`` (the form shows them in
    schema order, and Pydantic would put the inherited fields first), and the groups as ``x-groups``."""
    properties = schema["properties"]
    schema["properties"] = {name: properties[name] for name in model.form_fields()}
    schema["x-groups"] = [
        {"id": g.id, "title": g.title, "help": g.help, "open": g.open, "fields": list(g.fields)}
        for g in model.form_groups
    ]


# No class docstring: it would become the form schema's description.
# What every declarative connector's config has: type, default and form widget of each shared field, and
# its help where that is the same for every protocol. A connector's config adds its own fields, gives the
# others its own help (``with_help``) and says in ``form_groups`` where each field goes in the target form.
class DeclarativeConfig(BaseModel):
    model_config = ConfigDict(json_schema_extra=_in_form_order)

    #: Every field of the config, grouped and in the order the target form shows them.
    form_groups: ClassVar[tuple[FormGroup, ...]] = ()

    url: str = ""
    browser_user_agent: bool = Field(False, title="Browser User-Agent")
    user_agent: str = Field("", title="User-Agent")
    headers: dict[str, str] = Field(default_factory=dict, json_schema_extra=widget("keyvalue"))
    secret_headers: dict[str, str] = Field(
        default_factory=dict, json_schema_extra={"x-secret": True, **widget("keyvalue")}
    )
    query: dict[str, str] = Field(default_factory=dict, json_schema_extra=widget("keyvalue"))
    auth_type: AuthType = "none"
    auth_token: str = secret("", "Bearer token or API key (Auth Type Bearer or Header)")
    auth_header_name: str = Field("X-API-Key", description="Header that carries the token (Auth Type Header)")
    auth_username: str = ""
    auth_password: str = secret("", "Password (Auth Type Basic)")
    cookies: dict[str, str] = Field(
        default_factory=dict, json_schema_extra={"x-secret": True, **widget("keyvalue")}
    )
    cookie_scope: CookieScope = "conversation"
    history_system: str = Field(
        "",
        description="A system message sent first in {{history}} (empty = none)",
        json_schema_extra=widget("textarea"),
    )
    history_item: Any = Field(None, json_schema_extra=widget("json"))
    history_roles: dict[str, str] = Field(default_factory=dict, json_schema_extra=widget("keyvalue"))
    omit_null_fields: bool = True
    conversation_mode: ConversationMode = "stateless"
    client_id_format: ClientIdFormat = "token"
    conversation_id_path: str = "conversation_id"
    session_init: SetupRequest | None = None
    clear_request: SetupRequest | None = Field(
        None,
        title="Clear Conversation",
        description=(
            "Request sent before each new conversation to empty the history, e.g. what the app's Clear or New Chat "
            "button sends. For systems that put everything into one conversation"
        ),
    )
    setup_requests: list[SetupRequest] = Field(default_factory=list)
    session_scope: SessionScope = "run"
    stream_mode: StreamMode = "delta"
    done_marker: str = "[DONE]"
    error_path: str = ""
    error_code_path: str = ""
    metadata_paths: dict[str, str] = Field(default_factory=dict, json_schema_extra=widget("keyvalue"))
    usage_prompt_tokens_path: str = ""
    usage_completion_tokens_path: str = ""
    tool_calls_path: str = ""
    tool_results_path: str = ""
    retrieved_context_path: str = ""
    upload: UploadRequest | None = None
    allow_empty_reply: bool = False
    timeout_s: float = Field(120.0, ge=1)
    max_response_bytes: int = Field(DEFAULT_MAX_RESPONSE_BYTES, ge=10_000)
    verify_tls: bool = True
    proxy_url: ProxyUrl = proxy_field()

    @classmethod
    @override
    def __pydantic_init_subclass__(cls, **kwargs: Any) -> None:
        super().__pydantic_init_subclass__(**kwargs)
        if sorted(cls.form_fields()) != sorted(cls.model_fields):
            raise TypeError(f"{cls.__name__}.form_groups must name each of its fields once")

    @classmethod
    def form_fields(cls) -> Iterator[str]:
        return (name for g in cls.form_groups for name in g.fields)


def with_help(name: str, description: str) -> Any:
    """The shared field ``name`` of :class:`DeclarativeConfig` with a connector's own help text, for the
    connector's config to declare again (``headers: dict[str, str] = with_help("headers", "…")``)."""
    field = copy(DeclarativeConfig.model_fields[name])
    field.description = description
    return field
