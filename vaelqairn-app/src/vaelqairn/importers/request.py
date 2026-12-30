"""A request as the import works with it, whichever format it came from."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from email import message_from_string
from urllib.parse import SplitResult, urlsplit

from vaelqairn.traffic import SeenRequest


class TargetImportError(ValueError):
    """The input cannot be imported. The message is meant for the user."""


def url_parts(url: str) -> SplitResult:
    """:func:`~urllib.parse.urlsplit`, with an address that it refuses (``http://[::1``) read as an empty one: a
    recording holds many requests, and one such address must not stop the import. The request itself is reported as
    invalid (:func:`~.draft.assess.assess`)."""
    try:
        return urlsplit(url)
    except ValueError:
        return urlsplit("")


@dataclass
class ImportRequest:
    """One request, with what a format knows beyond the request itself (TLS off, a proxy)."""

    index: int
    url: str = ""
    method: str = "GET"
    #: (name, value, source) in order; the source is where the input had it, e.g. cURL's "-H", "-b" or "-u".
    headers: list[tuple[str, str, str]] = field(default_factory=list)
    body: str | None = None
    insecure: bool = False
    multipart: bool = False
    #: The text fields of a multipart form (name, value) in order, and its file fields (name, file name), which an
    #: import leaves out: the chat request sends the form fields only.
    form_fields: list[tuple[str, str]] = field(default_factory=list)
    form_files: list[tuple[str, str]] = field(default_factory=list)
    json_flag: bool = False
    #: A proxy (http, https or socks5), kept as the target's ``proxy_url``.
    proxy: str = ""
    #: The request must be signed with AWS Signature Version 4, which isn't supported.
    aws_sigv4: bool = False
    #: What to tell the user about it.
    warnings: list[str] = field(default_factory=list)

    def header(self, name: str) -> str | None:
        low = name.lower()
        for n, v, _ in reversed(self.headers):
            if n.lower() == low:
                return v
        return None


def import_request(seen: SeenRequest, index: int = 0) -> ImportRequest:
    """A request that was seen on its way."""
    headers = [(k, v, "-H") for k, v in seen.headers if not k.startswith(":")]
    out = ImportRequest(index, seen.url, seen.method, headers, seen.body)
    content_type = out.header("content-type") or ""
    if "multipart/form-data" in content_type.lower() and seen.body:
        parts = message_from_string(f"Content-Type: {content_type}\n\n{seen.body}")
        out.multipart = True
        for part in parts.get_payload() if parts.is_multipart() else []:
            if not isinstance(part, str):
                name = str(part.get_param("name", header="content-disposition") or "")
                filename = part.get_filename()
                if filename is not None:  # empty: a file input without a file
                    out.form_files.append((name, str(filename)))
                else:
                    out.form_fields.append((name, str(part.get_payload())))
    return out


#: A value that is only a shell variable, optionally after an auth scheme: ``$KEY``, ``Bearer ${KEY}``.
_SHELL_VAR = re.compile(
    r"(?P<scheme>(?:Bearer|Basic|Token|Key)\s+)?\$(?:(?P<name>[A-Za-z_]\w*)|\{(?P<braced>[A-Za-z_]\w*)\})",
    re.IGNORECASE,
)


def env_reference(value: str, where: str, warnings: list[str]) -> str:
    """A value that is a shell variable (``$OPENAI_API_KEY``, ``Bearer ${TOKEN}``, as in API docs) as a
    ``${ENV:NAME}`` reference: sent literally, it would fail every request with 401."""
    m = _SHELL_VAR.fullmatch(value)
    if m is None:
        return value
    var = m["name"] or m["braced"]
    warnings.append(
        f"The {where} used the shell variable ${var}: it is now ${{ENV:{var}}}. Set {var} in "
        "the environment before starting Vaelqairn."
    )
    return f"{m['scheme'] or ''}${{ENV:{var}}}"
