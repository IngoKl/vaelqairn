"""A message written in a page, and what the page sent for it.

The text of the message is known, so the request (or WebSocket frame) that carries it is found by the text and not
by its look. No I/O."""

from __future__ import annotations

from dataclasses import dataclass, field
from email import message_from_string
from urllib.parse import urlsplit

from vaelqairn.browser.driver import Answer, SeenRequest, SeenSocket, Traffic, carries
from vaelqairn.connectors.curl_import import CurlRequest, analyze_requests


@dataclass
class Captured:
    """One message written in a page, and what the page sent for it."""

    request: SeenRequest | None = None
    socket: SeenSocket | None = None
    #: The WebSocket frame that carried the message.
    frame: str = ""
    #: What the page asked for before, with the answers: a conversation is often created first.
    earlier: list[tuple[SeenRequest, Answer]] = field(default_factory=list)

    @property
    def where(self) -> str:
        """The request, for people."""
        if self.request is not None:
            return f"{self.request.method} {urlsplit(self.request.url).path}"
        return f"WebSocket {urlsplit(self.socket.url).path}" if self.socket else ""


def curl_request(seen: SeenRequest, index: int = 0) -> CurlRequest:
    """A captured request in the form the cURL import works with."""
    headers = [(k, v, "-H") for k, v in seen.headers if not k.startswith(":")]
    out = CurlRequest(index, seen.url, seen.method, headers, seen.body)
    content_type = out.header("content-type") or ""
    if "multipart/form-data" in content_type.lower() and seen.body:
        parts = message_from_string(f"Content-Type: {content_type}\n\n{seen.body}")
        out.multipart = True
        for part in parts.get_payload() if parts.is_multipart() else []:
            if not isinstance(part, str):
                name = str(part.get_param("name", header="content-disposition") or "")
                if part.get_filename():
                    out.form_files.append((name, str(part.get_filename())))
                else:
                    out.form_fields.append((name, str(part.get_payload())))
    return out


def find_message_request(traffic: Traffic, message: str) -> SeenRequest | None:
    """The request that took ``message`` to the assistant: of all that carry it (an analytics call can as well),
    the most chat-like one."""
    found = [
        r for r in traffic.requests if carries(r.body, message) or carries(urlsplit(r.url).query, message)
    ]
    if len(found) <= 1:
        return found[0] if found else None
    selected = analyze_requests([curl_request(r, i) for i, r in enumerate(found)], message=message).selected
    return found[selected or 0]


def find_message_frame(traffic: Traffic, message: str) -> tuple[SeenSocket, str] | None:
    for sock in reversed(traffic.sockets):
        for way, text in reversed(sock.frames):
            if way == "sent" and carries(text, message):
                return sock, text
    return None


def frames_after(sock: SeenSocket, frame: str) -> list[str]:
    """What the server sent after ``frame``."""
    at = max((i for i, f in enumerate(sock.frames) if f == ("sent", frame)), default=len(sock.frames))
    return [text for way, text in sock.frames[at + 1 :] if way == "received"]
