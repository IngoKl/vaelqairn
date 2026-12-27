"""Interpreting a curl command's options: :class:`CurlRequest` is the request curl would send."""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, field
from urllib.parse import quote, urlsplit, urlunsplit

from vaelqairn.connectors.curl_import.lexer import split_commands
from vaelqairn.connectors.http import check_proxy_url

HOWTO = (
    "In your browser's DevTools, Network tab, right-click the chat request → Copy → Copy as cURL "
    "(bash or cmd), and paste it here."
)


class CurlImportError(ValueError):
    """The paste holds no usable curl command. The message is meant for the user."""


def _names(text: str) -> frozenset[str]:
    return frozenset(text.split())


#: Short options that take a value → their long name.
_SHORT_WITH_VALUE = dict(
    pair.split("=")
    for pair in _names(
        "A=user-agent b=cookie c=cookie-jar C=continue-at d=data D=dump-header e=referer E=cert F=form "
        "H=header K=config m=max-time o=output P=ftp-port Q=quote r=range t=telnet-option T=upload-file "
        "u=user U=proxy-user w=write-out x=proxy X=request y=speed-time Y=speed-limit z=time-cond"
    )
)
#: Value-less short options that matter, and the ones that change nothing for an import.
_SHORT_FLAGS = {"G": "get", "I": "head", "k": "insecure", ":": "next"}
_SHORT_NOOP = set("LsSvifgNOJjlnpqRVZaBMh#0123456")
#: Long options that take a value and that we use.
_LONG_HANDLED = _names(
    "url request header cookie data data-raw data-binary data-ascii data-urlencode json user user-agent "
    "referer form form-string proxy preproxy socks4 socks4a socks5 socks5-hostname proxy-user oauth2-bearer "
    "url-query upload-file cookie-jar aws-sigv4 cert key"
)
#: Long options that take a value we don't need.
_LONG_IGNORED_VALUE = _names(
    "output max-time connect-timeout retry retry-delay retry-max-time cacert capath cert-type "
    "key-type pass ciphers tls13-ciphers interface resolve connect-to dns-servers limit-rate max-filesize "
    "max-redirs write-out dump-header trace trace-ascii stderr config range local-port unix-socket "
    "abstract-unix-socket tls-max expect100-timeout keepalive-time happy-eyeballs-timeout-ms alt-svc hsts "
    "variable noproxy proxy-header continue-at time-cond speed-time speed-limit telnet-option ftp-port "
    "quote output-dir create-file-mode pinnedpubkey crlfile egd-file random-file engine "
    "netrc-file proto proto-redir proto-default request-target service-name delegation login-options "
    "sasl-authzid mail-from mail-rcpt mail-auth header-file etag-save etag-compare ip-tos vlan-priority "
    "parallel-max rate retry-all-errors-delay ech ipfs-gateway"
)
#: Value-less long options (the ones that matter are handled in ``_CurlArgs._flag``).
_LONG_FLAGS = _names(
    "compressed insecure get head location location-trusted silent show-error verbose include fail "
    "fail-with-body fail-early globoff no-buffer path-as-is http1.0 http1.1 http2 http2-prior-knowledge "
    "http3 http3-only http0.9 tlsv1 tlsv1.0 tlsv1.1 tlsv1.2 tlsv1.3 sslv2 sslv3 ssl ssl-reqd ssl-no-revoke "
    "ssl-revoke-best-effort ssl-allow-beast ssl-auto-client-cert tcp-nodelay tcp-fastopen compressed-ssh "
    "raw tr-encoding ipv4 ipv6 no-progress-meter progress-bar remote-name remote-name-all "
    "remote-header-name remote-time create-dirs disable anyauth basic digest ntlm ntlm-wb negotiate "
    "junk-session-cookies styled-output sasl-ir crlf list-only xattr false-start proxy-insecure "
    "suppress-connect-headers ignore-content-length remove-on-error netrc netrc-optional proxytunnel "
    "append use-ascii parallel parallel-immediate retry-connrefused retry-all-errors next version help "
    "manual doh-insecure doh-cert-status cert-status ca-native proxy-ca-native skip-existing clobber "
    "show-headers trace-time trace-ids mptcp"
)

_URL_SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")
_OPAQUE_SCHEME = re.compile(
    r"^(data|blob|about|javascript|chrome|chrome-extension|moz-extension|file|mailto):", re.IGNORECASE
)
_HOSTISH = re.compile(
    r"^(localhost|\d{1,3}(?:\.\d{1,3}){3}|\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)(:\d+)?([/?#]|$)"
)


@dataclass
class CurlRequest:
    """One curl command, as curl would send it."""

    index: int
    url: str = ""
    method: str = "GET"
    #: (name, value, source) in order; source is e.g. "-H", "-b", "-u", "-A".
    headers: list[tuple[str, str, str]] = field(default_factory=list)
    body: str | None = None
    insecure: bool = False
    multipart: bool = False
    #: ``-F`` / ``--form`` text fields (name, value) in order, and the file fields (name, file name),
    #: which an import leaves out: the chat request sends the form fields only.
    form_fields: list[tuple[str, str]] = field(default_factory=list)
    form_files: list[tuple[str, str]] = field(default_factory=list)
    json_flag: bool = False
    #: ``-x`` / ``--proxy`` (http, https or socks5), kept as the target's ``proxy_url``.
    proxy: str = ""
    #: ``--aws-sigv4``: the request must be signed with AWS Signature Version 4, which isn't supported.
    aws_sigv4: bool = False
    warnings: list[str] = field(default_factory=list)

    def header(self, name: str) -> str | None:
        low = name.lower()
        for n, v, _ in reversed(self.headers):
            if n.lower() == low:
                return v
        return None


def _looks_like_url(word: str) -> bool:
    return bool(_URL_SCHEME.match(word) or _OPAQUE_SCHEME.match(word) or _HOSTISH.match(word))


def _add_query(url: str, extra: str) -> str:
    if not extra:
        return url
    try:
        parts = urlsplit(url)
    except ValueError:  # a malformed URL: kept as is, and reported as invalid when assessed
        return f"{url}{'&' if '?' in url else '?'}{extra}"
    query = f"{parts.query}&{extra}" if parts.query else extra
    return urlunsplit((parts.scheme, parts.netloc, parts.path, query, parts.fragment))


def _urlencode_part(value: str) -> str | None:
    """``--data-urlencode`` syntax (``content``, ``=content``, ``name=content``); None for the
    ``@file`` / ``name@file`` forms."""
    name, eq, content = value.partition("=")
    if eq:
        return f"{name}={quote(content, safe='')}" if name else quote(content, safe="")
    if "@" in value:
        return None
    return quote(value, safe="")


#: The curl option a header from ``extra`` came from, for the header table.
_EXTRA_SOURCES = {"authorization": "-u", "user-agent": "-A", "referer": "-e"}
#: The scheme of a proxy given without one, by option.
_PROXY_SCHEMES = {"proxy": "http", "socks5": "socks5", "socks5-hostname": "socks5h"}
#: Shell redirections that end up as words of the command.
_REDIRECTIONS = (">", ">>", "<", "2>&1")


#: curl's per-part options after a ``-F`` value (``;type=``, ``;filename=``, ``;headers=``, ``;encoder=``).
_FORM_OPTIONS = re.compile(r";\s*(?=(?:type|filename|headers|encoder)=)", re.IGNORECASE)
#: A quoted form value (``\"`` inside it is a quote), optionally followed by such options.
_FORM_QUOTED = re.compile(r'"((?:[^"\\]|\\.)*)"\s*(?:;.*)?', re.DOTALL)


#: A header value that is only a shell variable, optionally after an auth scheme: ``$KEY``,
#: ``Bearer ${KEY}``.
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


def _file_data_warning(value: str) -> str:
    return f"Request data from a file ({value}) can't be read; paste the body itself."


class _CurlArgs:
    """The options of one curl command, collected while reading its words (:meth:`read`), then turned
    into the request curl would send (:meth:`request`)."""

    def __init__(self, index: int) -> None:
        self.req = CurlRequest(index=index)
        self.urls: list[str] = []
        self.data: list[str] = []
        self.json_data: list[str] = []
        self.cookies: list[str] = []
        self.headers: list[tuple[str, str, str]] = []
        #: Headers from -A/-e/-u/--oauth2-bearer: lower name → (name, value).
        self.extra: dict[str, tuple[str, str]] = {}
        self.url_query: list[str] = []
        self.method: str | None = None
        self.get_mode = False
        self.head = False
        self.unknown: list[str] = []
        self.ignored_args: list[str] = []
        self.proxy_user: list[str] = []
        #: Set by ``--next``: what follows belongs to another request, which is not imported.
        self.done = False

    def warn(self, msg: str) -> None:
        if msg not in self.req.warnings:
            self.req.warnings.append(msg)

    # --- reading the words ----------------------------------------------------------------------
    def read(self, words: list[str]) -> None:
        """Read a command's words (``words[0]`` is ``curl``)."""
        i = 1
        end_of_options = False
        while i < len(words) and not self.done:
            word = words[i]
            i += 1
            if end_of_options or not word.startswith("-") or word == "-":
                self._argument(word)
            elif word == "--":
                end_of_options = True
            elif word.startswith("--"):
                i = self._long_option(word, words, i)
            else:
                i = self._short_options(word, words, i)

    def _argument(self, word: str) -> None:
        if _looks_like_url(word):
            self.urls.append(word)
        elif self.unknown and len(self.ignored_args) < len(self.unknown):
            self.ignored_args.append(word)  # most likely the value of the unknown option before it
        elif word.strip() and word not in _REDIRECTIONS:
            self.warn(f"Ignored the argument '{word[:60]}'.")

    def _long_option(self, word: str, words: list[str], i: int) -> int:
        """``--name``, ``--name=value`` or ``--name value``; returns the index of the next word."""
        name, eq, value = word[2:].partition("=")
        name = name.lower()
        if name in _LONG_HANDLED or name in _LONG_IGNORED_VALUE:
            if not eq:
                if i >= len(words):
                    self.warn(f"--{name} is missing its value.")
                    return i
                value = words[i]
                i += 1
            if name in _LONG_HANDLED:
                self._option(name, value)
        elif name in _LONG_FLAGS or name.startswith("no-"):
            self._flag(name)
        else:
            self.unknown.append(f"--{name}")
        return i

    def _short_options(self, word: str, words: list[str], i: int) -> int:
        """``-abc``, ``-Hvalue`` or ``-H value``; returns the index of the next word."""
        for j, ch in enumerate(word[1:], start=1):
            if ch in _SHORT_WITH_VALUE:
                value = word[j + 1 :]
                if not value:
                    if i >= len(words):
                        self.warn(f"-{ch} is missing its value.")
                        return i
                    value = words[i]
                    i += 1
                self._option(_SHORT_WITH_VALUE[ch], value)
                return i
            if ch in _SHORT_FLAGS:
                self._flag(_SHORT_FLAGS[ch])
            elif ch not in _SHORT_NOOP:
                self.unknown.append(f"-{ch}")
        return i

    def _option(self, name: str, value: str) -> None:
        """An option with a value (by its long name)."""
        match name:
            case "url":
                self.urls.append(value)
            case "request":
                self.method = value.strip().upper()
            case "header":
                self._header(value)
            case "cookie":
                if "=" in value:
                    self.cookies.append(value.strip().rstrip(";"))
                else:
                    self.warn(
                        f"Cookies from a file ({value}) can't be read; paste the cookie values instead."
                    )
            case "data" | "data-ascii" | "data-binary" | "json" if value.startswith("@"):
                self.warn(_file_data_warning(value))
            case "data" | "data-ascii" | "data-binary" | "data-raw":
                self.data.append(value)
            case "json":
                self.json_data.append(value)
            case "data-urlencode":
                part = _urlencode_part(value)
                if part is None:
                    self.warn(_file_data_warning(value))
                else:
                    self.data.append(part)
            case "user":
                user, sep, password = value.partition(":")
                if not sep:
                    self.warn(
                        "-u gives a user name without a password; enter the password in the target editor."
                    )
                token = base64.b64encode(f"{user}:{password}".encode()).decode()
                self.extra["authorization"] = ("Authorization", f"Basic {token}")
            case "oauth2-bearer":
                value = env_reference(value, "--oauth2-bearer option", self.req.warnings)
                self.extra["authorization"] = ("Authorization", f"Bearer {value}")
            case "user-agent":
                self.extra["user-agent"] = ("User-Agent", value)
            case "referer":
                if ref := value.removesuffix(";auto"):
                    self.extra["referer"] = ("Referer", ref)
            case "form" | "form-string":
                self._form(value, literal=name == "form-string")
            case "proxy" | "socks5" | "socks5-hostname":
                value = value.strip()
                self.req.proxy = value if _URL_SCHEME.match(value) else f"{_PROXY_SCHEMES[name]}://{value}"
            case "proxy-user":
                self.proxy_user.append(value)
            case "preproxy" | "socks4" | "socks4a":
                self.warn(
                    f"--{name} isn't supported; Vaelqairn's Proxy URL takes one http(s) or socks5 proxy."
                )
            case "aws-sigv4":
                self.req.aws_sigv4 = True
            case "cert" | "key":
                self.warn(
                    "Client certificates (--cert/--key, mutual TLS) aren't supported; the target must accept the "
                    "request without one."
                )
            case "url-query":
                if value.startswith("+"):
                    self.url_query.append(value[1:])
                elif (part := _urlencode_part(value)) is not None:
                    self.url_query.append(part)
            case "upload-file":
                self.warn(f"File uploads (-T {value}) can't be imported.")
                self.method = self.method or "PUT"
            case _:  # cookie-jar: where curl would save cookies
                pass

    def _form(self, value: str, *, literal: bool) -> None:
        """One ``-F name=value`` part: a text field, or a file (``@path``, ``<path``) that is left out.
        ``--form-string`` takes the value literally; ``-F`` drops curl's ``;type=…`` style options."""
        self.req.multipart = True
        name, sep, value = value.partition("=")
        name = name.strip()
        if not sep or not name:
            self.warn(f"Ignored the form part '{name[:60]}' (no name=value).")
            return
        if not literal and value[:1] in ("@", "<"):
            filename = _FORM_OPTIONS.split(value[1:], maxsplit=1)[0].strip().strip('"')
            self.req.form_files.append((name, filename))
            return
        if not literal:
            if quoted := _FORM_QUOTED.fullmatch(value):  # ";type=" inside the quotes is part of the value
                value = quoted[1].replace('\\"', '"')
            else:
                value = _FORM_OPTIONS.split(value, maxsplit=1)[0]
        self.req.form_fields.append((name, value))

    def _header(self, value: str) -> None:
        if value.startswith("@"):
            self.warn(f"Headers from a file ({value}) can't be read; add them in the target editor.")
            return
        name, sep, header_value = value.partition(":")
        if not sep:
            if value.endswith(";"):  # "Name;" sends an empty header
                self.headers.append((value[:-1].strip(), "", "-H"))
            return
        if name.strip() and (header_value := header_value.strip()):
            header_value = env_reference(header_value, f"{name.strip()} header", self.req.warnings)
            self.headers.append((name.strip(), header_value, "-H"))

    def _flag(self, name: str) -> None:
        """A value-less option that matters (the others change nothing for an import)."""
        match name:
            case "insecure":
                self.req.insecure = True
            case "get":
                self.get_mode = True
            case "head":
                self.head = True
            case "digest" | "ntlm" | "ntlm-wb" | "negotiate":
                self.warn(
                    f"--{name} authentication isn't supported; only basic and bearer auth are imported."
                )
            case "next":
                self.done = True  # its options must not be merged into the first request
                self.warn(
                    "--next (several requests in one command) isn't supported; only the first request is used."
                )
            case _:
                pass

    # --- the request ------------------------------------------------------------------------------
    def request(self) -> CurlRequest:
        """The request curl would send."""
        req = self.req
        if self.unknown:
            self.warn(f"Ignored unknown curl options: {', '.join(dict.fromkeys(self.unknown))}.")
        if req.aws_sigv4 and self.extra.get("authorization", ("", ""))[1].startswith("Basic "):
            del self.extra["authorization"]  # --user holds the AWS access key pair here, not a Basic login
        self._proxy()
        if self.urls:
            url = self.urls[0]
            if not _URL_SCHEME.match(url) and not _OPAQUE_SCHEME.match(url):
                url = "http://" + url
            if len(dict.fromkeys(self.urls)) > 1:
                self.warn("The command has several URLs; only the first one is used.")
            req.url = _add_query(url, "&".join(self.url_query))
        req.body = self._body()
        req.method = self._method()
        req.headers = self._headers()
        _read_multipart(req)
        return req

    def _proxy(self) -> None:
        """``-x`` with ``--proxy-user``, checked like the Proxy URL field."""
        req = self.req
        if req.proxy and self.proxy_user:
            parts = urlsplit(req.proxy)
            if not parts.username:
                user, _, password = self.proxy_user[-1].partition(":")
                cred = quote(user, safe="") + (f":{quote(password, safe='')}" if password else "")
                req.proxy = urlunsplit(
                    (parts.scheme, f"{cred}@{parts.netloc}", parts.path, parts.query, parts.fragment)
                )
        elif self.proxy_user:
            self.warn("--proxy-user without a proxy is ignored.")
        if req.proxy:
            try:
                check_proxy_url(req.proxy)
            except ValueError as e:
                self.warn(f"The proxy (-x) is left out: {e}.")
                req.proxy = ""

    def _body(self) -> str | None:
        """The body (``-G`` moves it into the query string)."""
        body: str | None = None
        if self.json_data:
            self.req.json_flag = True
            json_body = "".join(self.json_data)
            body = "&".join([*self.data, json_body]) if self.data else json_body
        elif self.data:
            body = "&".join(self.data)
        if self.get_mode and body is not None:
            self.req.url = _add_query(self.req.url, body) if self.req.url else self.req.url
            return None
        return body

    def _method(self) -> str:
        if self.method:
            return self.method
        if self.head:
            return "HEAD"
        if self.get_mode:
            return "GET"
        return "POST" if self.req.body is not None or self.req.multipart else "GET"

    def _headers(self) -> list[tuple[str, str, str]]:
        """Explicit -H first; -A/-e/-u/--oauth2-bearer/--json only where no -H gave the same header."""
        explicit = {n.lower() for n, _, _ in self.headers}
        out = list(self.headers)
        out += [
            (n, v, _EXTRA_SOURCES.get(low, "--oauth2-bearer"))
            for low, (n, v) in self.extra.items()
            if low not in explicit
        ]
        if self.req.json_flag:
            if "content-type" not in explicit:
                out.append(("Content-Type", "application/json", "--json"))
            if "accept" not in explicit:
                out.append(("Accept", "application/json", "--json"))
        if self.cookies:
            jar = "; ".join(self.cookies)
            existing = next((k for k, (n, _, _) in enumerate(out) if n.lower() == "cookie"), None)
            if existing is not None:
                name, value, _source = out[existing]
                out[existing] = (name, f"{value}; {jar}", "-H/-b")
            else:
                out.append(("Cookie", jar, "-b"))
        return out


_BOUNDARY = re.compile(r'multipart/form-data\s*;.*?boundary=(?:"([^"]+)"|([^\s;]+))', re.IGNORECASE)
_PART_NAME = re.compile(r'(?<![\w-])name="((?:[^"\\]|\\.)*)"', re.IGNORECASE)
_PART_FILE = re.compile(r'(?<![\w-])filename="((?:[^"\\]|\\.)*)"', re.IGNORECASE)


def _read_multipart(req: CurlRequest) -> None:
    """A multipart body sent as data (how browsers write a form in "Copy as cURL") as form fields, like
    ``-F``. Its Content-Type header goes: the request built from the fields has its own boundary."""
    found = _BOUNDARY.search(req.header("Content-Type") or "")
    if not found or not req.body or req.multipart:
        return
    marker = "--" + (found[1] or found[2])
    for part in req.body.split(marker)[1:]:
        # cmd pastes carry bare newlines, the other formats CRLF
        head, gap, value = part.replace("\r\n", "\n").removeprefix("\n").partition("\n\n")
        name = _PART_NAME.search(head)
        if not gap or not name:
            continue
        if filename := _PART_FILE.search(head):
            req.form_files.append((name[1], filename[1]))
        else:
            req.form_fields.append((name[1], value.removesuffix("\n")))
    if not req.form_fields and not req.form_files:
        return  # not in the shape the header announces: left as it is
    req.multipart, req.body = True, None
    req.headers = [h for h in req.headers if h[0].lower() != "content-type"]


def parse_curl_words(words: list[str], index: int = 0) -> CurlRequest:
    """Interpret one curl command's arguments (``words[0]`` is ``curl``)."""
    args = _CurlArgs(index)
    args.read(words)
    return args.request()


def parse_curl(text: str) -> list[CurlRequest]:
    """Every curl command in a paste. Raises :class:`CurlImportError` when there is none."""
    if not text or not text.strip():
        raise CurlImportError(f"Nothing to import. {HOWTO}")
    # PowerShell's "curl" is an alias of Invoke-WebRequest ("curl -Uri … -Method …"): not curl.
    commands = [w for w in split_commands(text) if not _POWERSHELL_ARGS.intersection(a.lower() for a in w)]
    if not commands:
        if _POWERSHELL.search(text):
            raise CurlImportError(
                "This looks like a PowerShell command (Copy as PowerShell / Invoke-WebRequest), which "
                "isn't supported. Use Copy as cURL (bash) or Copy as cURL (cmd) instead."
            )
        if _FETCH.search(text):
            raise CurlImportError(
                "This looks like a JavaScript fetch() call (Copy as fetch), which isn't supported. "
                "Use Copy as cURL (bash) or Copy as cURL (cmd) instead."
            )
        raise CurlImportError(f"No curl command found. {HOWTO}")
    requests = [parse_curl_words(words, k) for k, words in enumerate(commands)]
    if _POWERSHELL.search(text):
        requests[0].warnings.append("Ignored the PowerShell commands in the paste (only curl is supported).")
    return requests


_POWERSHELL = re.compile(
    r"Invoke-WebRequest|Invoke-RestMethod|New-Object\s+Microsoft\.PowerShell|-WebSession\b|-UseBasicParsing\b"
    r"|\bcurl(?:\.exe)?\s+-Uri\b",
    re.IGNORECASE,
)
_POWERSHELL_ARGS = {"-uri", "-method", "-headers", "-websession", "-usebasicparsing", "-contenttype"}
_FETCH = re.compile(r"\bfetch\(\s*[\"'`]")
