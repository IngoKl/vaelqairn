"""Secret fields: env-var resolution, masking for the API, redaction for snapshots/exports and
scrubbing of secret values from records."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable
from typing import Any
from urllib.parse import quote, quote_plus, unquote

from pydantic import BaseModel

ENV_RE = re.compile(r"\$\{ENV:([A-Za-z_][A-Za-z0-9_]*)\}")
MASK = "********"
REDACTED = "***redacted***"
#: ``${ENV:NAME}`` values whose NAME contains one of these are scrubbed from recorded requests.
SECRET_ENV_HINTS = ("KEY", "TOKEN", "SECRET", "PASS", "PWD", "AUTH", "CREDENTIAL", "COOKIE", "SESSION")
#: Shorter values are not scrubbed (they would mangle every record they happen to occur in).
MIN_SCRUB_LEN = 3
#: Header names containing one of these carry credentials: masked in the API, recorded as ``***`` and
#: redacted in snapshots (``connectors.http.redact_headers`` and the nested rules below).
SENSITIVE_HEADER_HINTS = (
    "authorization",
    "auth",
    "api-key",
    "apikey",
    # e.g. Ocp-Apim-Subscription-Key, X-Goog-Api-Key, X-Access_Key (a bare "key" hid X-Monkey too)
    "-key",
    "_key",
    "cookie",
    "token",
    "secret",
    "password",
    "session",
    "credential",
    "signature",
)


def secret_fields(config_model: type[BaseModel]) -> set[str]:
    out: set[str] = set()
    for name, field in config_model.model_fields.items():
        extra = field.json_schema_extra
        if isinstance(extra, dict) and extra.get("x-secret"):
            out.add(name)
    return out


def credential_fields(connector_cls: Any) -> list[str]:
    """Config fields a target's second account may override: the connector's declared credential
    fields, else its secret fields."""
    declared = [
        f for f in getattr(connector_cls, "credential_fields", ()) if f in connector_cls.Config.model_fields
    ]
    return declared or sorted(secret_fields(connector_cls.Config))


def resolve_env(value: Any) -> Any:
    """Replace ``${ENV:NAME}`` references (recursively) with environment values."""
    if isinstance(value, str):
        return ENV_RE.sub(lambda m: os.environ.get(m.group(1), ""), value)
    if isinstance(value, dict):
        return {k: resolve_env(v) for k, v in value.items()}
    if isinstance(value, list):
        return [resolve_env(v) for v in value]
    return value


def missing_env(value: Any) -> list[str]:
    """Names of the ``${ENV:NAME}`` references (at any depth) whose variable is unset or empty, which
    :func:`resolve_env` would turn into empty strings, in order of appearance."""
    found: list[str] = []
    if isinstance(value, str):
        found = [m.group(1) for m in ENV_RE.finditer(value) if not os.environ.get(m.group(1))]
    elif isinstance(value, dict):
        found = [n for v in value.values() for n in missing_env(v)]
    elif isinstance(value, list):
        found = [n for v in value for n in missing_env(v)]
    return list(dict.fromkeys(found))


def missing_env_message(names: list[str]) -> str:
    """The error for :func:`missing_env`'s names."""
    many = len(names) > 1
    return (
        f"Environment variable{'s' if many else ''} {', '.join(names)} {'are' if many else 'is'} not set "
        f"(the configuration references {'them' if many else 'it'} as ${{ENV:NAME}}): set "
        f"{'them' if many else 'it'} in Vaelqairn's .env file or where it runs, then start it again (it reads the environment at start)."
    )


def is_env_ref(value: Any) -> bool:
    return isinstance(value, str) and bool(ENV_RE.fullmatch(value.strip()))


def _per_value(value: dict[Any, Any], replacement: str) -> dict[Any, Any]:
    """A mapping secret (``name → value``, e.g. secret headers or cookies): each literal value is
    replaced and the names stay visible. Env references are kept, like for plain secret fields."""
    return {k: replacement if isinstance(v, str) and v and not is_env_ref(v) else v for k, v in value.items()}


def mask_config(config: dict[str, Any], config_model: type[BaseModel]) -> dict[str, Any]:
    """For API output: secret values become ``MASK`` (env references are shown as-is). A secret
    mapping (``dict[str, str]``) keeps its names and masks each value. Credentials outside the secret
    fields (credential-looking headers at any depth, e.g. in ``headers`` or in a setup or upload
    request, and credential-looking keys in request bodies) are masked too, with the rules
    :func:`redact_config` uses; :func:`merge_secrets` restores them on update."""
    out = _redact_nested(dict(config), replacement=MASK, header_mask=MASK)
    for name in secret_fields(config_model):
        v = out.get(name)
        if isinstance(v, dict):
            out[name] = _per_value(v, MASK)
        elif v and not is_env_ref(v):
            out[name] = MASK
    return out


class MaskedSecretError(ValueError):
    """A masked value in a list entry (a setup request, a frame) that no stored value belongs to: saving it
    would blank the secret, or hand it another entry's. ``path`` is where it sits, e.g.
    ``("init_frames", 1, "token")``; ``reason`` says what to do about it."""

    reason = (
        f"This masked value ({MASK}) has no stored value to keep: its entry was changed, moved or added, "
        "or several stored entries look alike. Enter the value again"
    )

    def __init__(self, path: tuple[str | int, ...]) -> None:
        self.path = path
        where = "".join(f"[{p}]" if isinstance(p, int) else f".{p}" for p in path).lstrip(".")
        super().__init__(f"{where}: {self.reason}")


def _same_item(new: dict[str, Any], old: dict[str, Any]) -> bool:
    """Whether an edited list entry (e.g. one setup request) may still take the secrets of the stored
    entry at its place: a request whose URL or method changed gets no stored secrets."""
    # Compared as masked: the editor sends back a URL whose credentials it never saw.
    urls = [_redact_url(u, MASK) if isinstance(u := item.get("url"), str) else u for item in (new, old)]
    return urls[0] == urls[1] and new.get("method") == old.get("method")


def has_mask(value: Any) -> bool:
    """Whether a value the editor sent holds a masked secret, at any depth."""
    if isinstance(value, dict):
        return any(has_mask(v) for v in value.values())
    if isinstance(value, list):
        return any(has_mask(v) for v in value)
    return isinstance(value, str) and MASK in value  # a URL carries it inside the string


def _stored_entries(new: list[Any], old: list[Any], in_body: bool) -> list[Any]:
    """For each entry of an edited list, the stored entry its masked values belong to (``None``: none can
    be told). An entry sent back as the API showed it is the stored entry that looks like it, wherever it
    now sits, so removing, adding and moving entries keeps every secret with its entry. Stored entries
    that look alike but differ are told apart only while all of them are still there (then in order). An
    entry that was edited matches none: it takes the stored entry at its place only when the list is as
    long as before and that stored entry was not sent back elsewhere."""
    shown = [_redact_nested(o, in_body=in_body, replacement=MASK, header_mask=MASK) for o in old]
    out: list[Any] = []
    for i, v in enumerate(new):
        prev = None
        if not has_mask(v):
            pass  # nothing to restore
        elif alike := [j for j, s in enumerate(shown) if s == v]:
            twins = [k for k, w in enumerate(new) if w == v]
            if all(old[j] == old[alike[0]] for j in alike):
                prev = old[alike[0]]
            elif len(twins) == len(alike):
                prev = old[alike[twins.index(i)]]
        elif len(new) == len(old) and not any(w == shown[i] for w in new):
            prev = old[i]
            if isinstance(v, dict) and isinstance(prev, dict) and not _same_item(v, prev):
                prev = None
        out.append(prev)
    return out


def restore_masked(new: Any, old: Any) -> Any:
    """``MASK`` values nested anywhere in ``new`` take the stored value at the same path in ``old``; a
    masked value without a stored one becomes empty. In a list the path goes through the stored entry
    that the new one is (:func:`_stored_entries`), not through its index, and a masked value there that
    has nothing to restore is refused (:class:`MaskedSecretError`), never blanked. (Free-form structures
    use it directly, e.g. a target's delivery channels; a connector config goes through
    :func:`merge_secrets`.)"""
    return _restored(new, old, (), in_body=False, listed=False)


def _restored(new: Any, old: Any, path: tuple[str | int, ...], *, in_body: bool, listed: bool) -> Any:
    """:func:`restore_masked` at ``path``. ``in_body``: inside a request body, as :func:`_redact_nested`
    counts it; ``listed``: inside an entry of a stored list, where a mask must find its value."""
    if isinstance(new, dict):
        stored = old if isinstance(old, dict) else {}
        out: dict[Any, Any] = {}
        for k, v in new.items():
            if v == MASK:
                prev = stored.get(k)
                if listed and not isinstance(prev, str):
                    raise MaskedSecretError((*path, k))
                out[k] = prev if isinstance(prev, str) else ""
            else:
                inside = in_body or str(k) in _BODY_KEYS
                out[k] = _restored(v, stored.get(k), (*path, k), in_body=inside, listed=listed)
        return out
    if isinstance(new, list):
        if not isinstance(old, list):  # nothing stored at all (a new surface, another connector)
            return [_restored(v, None, (*path, i), in_body=in_body, listed=listed) for i, v in enumerate(new)]
        entries = _stored_entries(new, old, in_body)
        return [
            _restored(v, prev, (*path, i), in_body=in_body, listed=True)
            for i, (v, prev) in enumerate(zip(new, entries, strict=True))
        ]
    if isinstance(new, str):
        value, complete = _restore_url(new, old)
        if listed and not complete:
            raise MaskedSecretError(path)
        return value
    return new


def merge_secrets(new: dict[str, Any], old: dict[str, Any], config_model: type[BaseModel]) -> dict[str, Any]:
    """On update: a secret still equal to ``MASK`` keeps its stored value (per entry for a secret
    mapping, and at the same path for nested credentials; a masked entry without a stored value
    becomes empty, and one in a list is refused: :func:`restore_masked`)."""
    out = dict(new)
    for name in secret_fields(config_model):
        v = out.get(name)
        if v == MASK:
            out[name] = old.get(name, "")
        elif isinstance(v, dict):
            stored = old_value if isinstance(old_value := old.get(name), dict) else {}
            out[name] = {k: (stored.get(k, "") if x == MASK else x) for k, x in v.items()}
    return restore_masked(out, old)


#: Keys that look like credentials (used inside request bodies, and for connectors that are not
#: installed, whose secret fields are unknown; ``target_editing`` masks and exports with the same rules).
_SECRETISH_KEY = re.compile(
    r"(api_?key|token|secret|passw|pwd|credential|cookie|authorization)", re.IGNORECASE
)
_NOT_SECRET_SUFFIX = ("_path", "_name", "_type", "_mode", "_scope")
_HEADER_KEYS = ("headers", "extra_headers")
#: Config keys holding request bodies or query parameters, at any depth (e.g. ``setup_requests[].body``),
#: including WebSocket frames (``ws_chat``) and upload form fields.
_BODY_KEYS = (
    "body",
    "body_template",
    "extra_body",
    "json",
    "data",
    "query",
    "params",
    "form_fields",
    "send_template",
    "init_frames",
    "pong_template",
    "sio_auth",
)


def _plain_secret(value: Any) -> bool:
    """A literal value: ``${ENV:NAME}`` references and ``{{placeholders}}`` are not secret."""
    return isinstance(value, str) and bool(value) and not is_env_ref(value) and "{{" not in value


def _secretish(key: str) -> bool:
    return bool(_SECRETISH_KEY.search(key)) and not key.endswith(_NOT_SECRET_SUFFIX)


#: The password in ``scheme://user:password@host`` as ``(user:, password)``. A user name alone is taken for one
#: (``("", token)``): some services expect their token there (``https://token@host``, ``https://token:@host``).
_URL_PASSWORD = re.compile(r"(?<=://)((?:[^/?#@:]*:)?)([^/?#\s]+)(?=@)")
#: A query parameter as ``(?name=, value)``.
_URL_PARAM = re.compile(r"([?&]([^=&#\s]+)=)([^&#\s]*)")
#: Query parameter names that carry a credential. Narrow on purpose (whole names and endings, where
#: :data:`_SECRETISH_KEY` searches a config key anywhere): a recorded URL is evidence, so ``max_tokens``,
#: ``token_count`` or ``sort_key`` must stay readable and must not have their values scrubbed.
_URL_SECRET_PARAM = re.compile(
    r"^(?:key|sig|auth)$|(?:api|access|subscription|private|app|client|auth)[_-]?key$"
    r"|(?:token|secret|signature|password|passwd|pwd|credentials?|apikey|jwt|ticket|cookie|authorization)$",
    re.IGNORECASE,
)
_URL_SCHEMES = ("http://", "https://", "ws://", "wss://")
#: Config keys whose dict becomes the query string of a request (``query``, ``setup_requests[].query``).
_QUERY_KEYS = ("query", "params")
#: A value only guessed to be a secret (from a URL, or the token behind an auth scheme) is scrubbed
#: wherever it occurs only when it is this long: ``Bearer EMPTY`` or ``?key=1`` would blank records.
_MIN_URL_SECRET_LEN = 6
_MIN_TOKEN_LEN = 8


def url_credential_param(name: str) -> bool:
    """Whether a query parameter of this name carries a credential (``?access_token=``, ``?ticket=``). The one
    rule for URLs: what the cURL import moves to a secret field or warns about is what :func:`redact_url`
    and the scrubbing of records remove."""
    return bool(_URL_SECRET_PARAM.search(name))


def _query_credentials(key: str, value: Any, *, in_body: bool) -> set[str]:
    """The names in a request's query dict that carry a credential by the rule for URLs (``key``, ``sig``):
    the parameter must not be readable here when it is hidden in the address. A ``query`` inside a request
    body is no query string."""
    if in_body or key not in _QUERY_KEYS or not isinstance(value, dict):
        return set()
    return {str(k) for k, v in value.items() if url_credential_param(str(k)) and _plain_secret(v)}


def _url_credential(value: str) -> bool:
    """A literal credential in a URL: not an env reference and not a ``{payload}``-style placeholder."""
    return _plain_secret(value) and "{" not in value


def _redact_url(value: str, replacement: str) -> str:
    """A URL with the credentials written into it (a password, a ``?key=``) replaced."""
    if not value.lower().startswith(_URL_SCHEMES):
        return value
    value = _URL_PASSWORD.sub(lambda m: m[1] + (replacement if _url_credential(m[2]) else m[2]), value)
    return _URL_PARAM.sub(
        lambda m: m[1] + (replacement if url_credential_param(m[2]) and _url_credential(m[3]) else m[3]),
        value,
    )


def _url_secrets(value: str) -> list[str]:
    """The credentials written into a URL, as written and percent-decoded."""
    if not value.lower().startswith(_URL_SCHEMES):
        return []
    logins = [(m[1], m[2].rstrip(":") if not m[1] else m[2]) for m in _URL_PASSWORD.finditer(value)]
    # A user name alone is hidden in the URL, but searched for elsewhere only when it looks like a token:
    # an "anonymous" would blank records.
    found = [v for user, v in logins if user or (len(v) >= _MIN_TOKEN_LEN and re.search(r"\d", v))]
    found += [m[3] for m in _URL_PARAM.finditer(value) if url_credential_param(m[2])]
    return [
        form
        for v in found
        if _url_credential(v) and len(v) >= _MIN_URL_SECRET_LEN
        for form in (v, unquote(v))
    ]


def redact_url(url: str) -> str:
    """A recorded request URL with the credentials written into it replaced, however short."""
    return _redact_url(url, REDACTED)


def _origin(url: str) -> tuple[str, str]:
    """Scheme and host[:port] of a URL, without any user name and password."""
    scheme, _, rest = url.partition("://")
    host = re.split(r"[/?#]", rest, maxsplit=1)[0].rpartition("@")[2]
    return scheme.lower(), host.lower()


def _restore_url(new: str, old: Any) -> tuple[str, bool]:
    """A URL sent back with masked parts gets them from the stored URL, but only for the same scheme
    and host: a stored secret is never moved to another server. Without a source they become empty;
    the flag says whether every masked part found its value."""
    if MASK not in new or not new.lower().startswith(_URL_SCHEMES):
        return new, True
    password, named, params = None, False, {}
    if isinstance(old, str) and _origin(old) == _origin(new):
        if found := _URL_PASSWORD.search(old):
            password, named = found[2], bool(found[1])
        for m in _URL_PARAM.finditer(old):
            params.setdefault(m[2], []).append(m[3])
    missing = False

    def user_info(m: re.Match[str]) -> str:
        nonlocal missing
        if m[2] != MASK:
            return m[0]
        # A token that stood alone is no password of a user, and the other way round.
        known = password if named == bool(m[1]) else None
        missing = missing or known is None
        return m[1] + (known or "")

    def param(m: re.Match[str]) -> str:
        nonlocal missing
        if m[3] != MASK:
            return m[0]
        values = params.get(m[2])
        missing = missing or not values
        return m[1] + (values.pop(0) if values else "")

    new = _URL_PASSWORD.sub(user_info, new)
    return _URL_PARAM.sub(param, new), not missing


def _redact_nested(
    value: Any, *, in_body: bool = False, replacement: str = REDACTED, header_mask: str = "***"
) -> Any:
    """Credential-looking headers (at any depth, e.g. login setup requests) become ``header_mask``;
    credential-looking keys inside request bodies and query templates become ``replacement``, and so
    do credentials inside URLs."""
    if isinstance(value, str):
        return _redact_url(value, replacement)
    if isinstance(value, list):
        return [
            _redact_nested(v, in_body=in_body, replacement=replacement, header_mask=header_mask)
            for v in value
        ]
    if not isinstance(value, dict):
        return value
    out: dict[str, Any] = {}
    for k, v in value.items():
        key = str(k)
        if key in _HEADER_KEYS and isinstance(v, dict):
            out[k] = {
                hk: header_mask
                if _plain_secret(hv) and any(h in str(hk).lower() for h in SENSITIVE_HEADER_HINTS)
                else hv
                for hk, hv in v.items()
            }
        elif in_body and _secretish(key) and _plain_secret(v):
            out[k] = replacement
        else:
            out[k] = _redact_nested(
                v, in_body=in_body or key in _BODY_KEYS, replacement=replacement, header_mask=header_mask
            )
            for name in _query_credentials(key, v, in_body=in_body):
                out[k][name] = replacement
    return out


def hide_unknown_secrets(
    config: dict[str, Any], replacement: str, *, header_mask: str | None = None
) -> dict[str, Any]:
    """For a connector that is not installed (its secret fields are unknown): every credential-looking
    value becomes ``replacement`` (headers ``header_mask``, default the same): top-level keys, secret
    mappings (``secret_headers``, ``cookies``), headers and request-body keys at any depth."""
    mask = replacement if header_mask is None else header_mask
    out = _redact_nested(dict(config), replacement=replacement, header_mask=mask)
    for k, v in out.items():
        if _secretish(str(k)) and _plain_secret(v):
            out[k] = replacement
        elif _secretish(str(k)) and isinstance(v, dict):
            out[k] = _per_value(v, replacement)
    return out


def redact_config(config: dict[str, Any], config_model: type[BaseModel] | None) -> dict[str, Any]:
    """For snapshots and exports: secrets are removed, also nested ones (setup request headers and
    login bodies). ``${ENV:NAME}`` references stay visible, and so do ``{{placeholders}}`` in nested
    values; they are not secret. Idempotent, so stored snapshots can be redacted again when read."""
    if config_model is None:  # connector not installed: its secret fields are unknown
        return hide_unknown_secrets(config, REDACTED, header_mask="***")
    out = _redact_nested(dict(config))
    for name in secret_fields(config_model):
        v = out.get(name)
        if isinstance(v, dict):
            out[name] = _per_value(v, REDACTED)
        elif v and not is_env_ref(v):
            out[name] = REDACTED
    return out


def env_secret_values(value: Any) -> set[str]:
    """The values of a raw config's ``${ENV:NAME}`` references whose NAME marks a secret
    (``SECRET_ENV_HINTS``), wherever they are used (URL, headers, setup request bodies)."""
    found: set[str] = set()
    if isinstance(value, str):
        for m in ENV_RE.finditer(value):
            name = m.group(1)
            env = os.environ.get(name, "")
            if env and any(h in name.upper() for h in SECRET_ENV_HINTS):
                found.add(env)
    elif isinstance(value, dict):
        for v in value.values():
            found |= env_secret_values(v)
    elif isinstance(value, list):
        for v in value:
            found |= env_secret_values(v)
    return found


#: A header value such as ``Bearer abc``: a server may echo the token without its scheme.
_AUTH_SCHEME = re.compile(r"(?:bearer|basic|token|apikey)\s+(\S+)", re.IGNORECASE)


def scrub_list(values: Iterable[Any]) -> tuple[str, ...]:
    """Secret values to remove from records, longest first: each value, the token behind an auth
    scheme, and their URL-encoded and JSON-escaped forms."""
    out: set[str] = set()
    for value in values:
        if not isinstance(value, str):
            continue
        token = _AUTH_SCHEME.fullmatch(value)
        bare = token[1] if token and len(token[1]) >= _MIN_TOKEN_LEN else None
        for v in (value, bare) if bare else (value,):
            if len(v) >= MIN_SCRUB_LEN:
                out |= {v, quote(v, safe=""), quote_plus(v, safe="")}
                out |= {json.dumps(v)[1:-1], json.dumps(v, ensure_ascii=False)[1:-1]}
    return tuple(sorted(out, key=len, reverse=True))


def nested_secret_values(value: Any, *, in_body: bool = False) -> list[str]:
    """The literal values :func:`redact_config` hides below the top level: credential-looking headers
    (at any depth) and credential-looking keys inside request bodies, query templates, frames and
    upload form fields."""
    out: list[str] = []
    if isinstance(value, str):
        out += _url_secrets(value)
    elif isinstance(value, list):
        for v in value:
            out += nested_secret_values(v, in_body=in_body)
    elif isinstance(value, dict):
        for k, v in value.items():
            key = str(k)
            if key in _HEADER_KEYS and isinstance(v, dict):
                out += [
                    hv
                    for hk, hv in v.items()
                    if _plain_secret(hv) and any(h in str(hk).lower() for h in SENSITIVE_HEADER_HINTS)
                ]
            elif in_body and _secretish(key) and _plain_secret(v):
                out.append(v)
            else:
                out += nested_secret_values(v, in_body=in_body or key in _BODY_KEYS)
                names = _query_credentials(key, v, in_body=in_body)
                out += [v[n] for n in names if not _secretish(n) and len(v[n]) >= _MIN_URL_SECRET_LEN]
    return out


def connector_secrets(connector: Any) -> tuple[str, ...]:
    """What to scrub for a connector: its secret fields' values, the literal credentials nested in its
    config (as :func:`redact_config` finds them) and the secret environment values its config
    referenced (``redact_values``, set by ``build_connector``)."""
    config = getattr(connector, "config", None)
    values: list[Any] = []
    for name in secret_fields(type(config)) if config else ():
        v = getattr(config, name, None)
        values.extend(v.values() if isinstance(v, dict) else [v])  # a secret mapping: its values
    if isinstance(config, BaseModel):
        values += nested_secret_values(config.model_dump(mode="json"))
    return scrub_list([*values, *(getattr(connector, "redact_values", ()) or ())])


def scrub(value: Any, secrets: tuple[str, ...]) -> Any:
    """Replace every occurrence of ``secrets`` in the strings of ``value`` (recursively), keys of
    objects included: a system may echo a header map keyed by value."""
    if not secrets:
        return value
    if isinstance(value, str):
        for s in secrets:
            if s in value:
                value = value.replace(s, REDACTED)
        return value
    if isinstance(value, dict):
        return {(scrub(k, secrets) if isinstance(k, str) else k): scrub(v, secrets) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub(v, secrets) for v in value]
    return value


def strip_secrets(config: dict[str, Any], config_model: type[BaseModel] | None) -> dict[str, Any]:
    """For target export files: secret values are blanked."""
    out = dict(config)
    if config_model is not None:
        for name in secret_fields(config_model):
            if isinstance(out.get(name), dict):
                out[name] = _per_value(out[name], "")  # names stay, so the file still validates
            elif out.get(name) and not is_env_ref(out[name]):
                out[name] = ""
    return out


# --- credentials nested in free-form structures (e.g. a target's delivery channels) ------------------
def mask_nested(value: Any) -> Any:
    """For API output: credential-looking headers and request-body keys at any depth become ``MASK``;
    :func:`restore_masked` puts the stored values back on update."""
    return _redact_nested(value, replacement=MASK, header_mask=MASK)


def redact_nested(value: Any) -> Any:
    """For snapshots: credential-looking headers and request-body keys at any depth are removed."""
    return _redact_nested(value)


def blank_nested(value: Any) -> Any:
    """For export files: credential-looking headers and request-body keys at any depth (e.g. a login
    setup request's literal password) are blanked; env references and placeholders stay."""
    return _redact_nested(value, replacement="", header_mask="")
