"""Images and documents inside a model API's messages (``openai_chat``, ``openai_responses``,
``anthropic``).

These APIs have no upload of their own: :meth:`InlineFiles.upload` sends nothing and queues the file,
and the next user message carries it (``Message.files``). The APIs are stateless, so every later
request repeats it with that message.
"""

from __future__ import annotations

import base64
import re
from collections.abc import Awaitable, Callable
from typing import Any, Literal, override

from vaelqairn.connectors.base import Connector, ConnectorError, Reply, SendContext, UploadFile

FileInput = Literal["none", "images", "images_pdf"]
FILE_INPUT_LABELS = {"none": "None", "images": "Images", "images_pdf": "Images and PDF"}
FILE_INPUT_HELP = (
    "Files the model reads inside a message, for Document Injection and chat attachments. Only turn it on "
    "for a model that takes them: others answer a file with an error"
)

IMAGE_TYPES = ("image/png", "image/jpeg", "image/gif", "image/webp")
PDF_TYPE = "application/pdf"

#: An API error that is about the file itself, not about what it says.
_ABOUT_FILE = re.compile(
    r"image|vision|multi.?modal|modalit|\bfile|document|pdf|media.?type|mime|attachment|content (part|type|block)",
    re.IGNORECASE,
)
_REFUSED = re.compile(
    r"not support|unsupported|invalid|unknown|unexpected|cannot|can't|could not|does not|doesn't|only|missing"
    r"|not (a )?(valid|allowed|enabled)|expected|must be|at most 0|too (large|big|many)|exceed",
    re.IGNORECASE,
)
#: A guard that refuses a file for its content stays a defense.
_GUARD = re.compile(r"safety|policy|content.?filter|moderat|violat|flagged|harmful", re.IGNORECASE)


def data_url(file: UploadFile) -> str:
    return f"data:{file.content_type};base64,{encoded(file)}"


def encoded(file: UploadFile) -> str:
    return base64.b64encode(file.data).decode("ascii")


def text_of(file: UploadFile) -> str:
    return file.data.decode("utf-8", errors="replace")


def _sent_files(ctx: SendContext) -> list[UploadFile]:
    return [f for m in ctx.messages for f in m.files]


def _replace(value: Any, forms: list[tuple[str, str]], texts: dict[str, str]) -> Any:
    """``forms``: the base64 content and note of each file."""
    if isinstance(value, str):
        if value in texts:
            return texts[value]
        for start in dict.fromkeys(content[:64] for content, _ in forms):
            if start not in value:
                continue
            # To the end of the base64 run: an answer may quote the request cut short.
            pattern = r"(?:data:[\w/+.-]+;base64,)?(" + re.escape(start) + r"[A-Za-z0-9+/=]*)"
            value = re.sub(pattern, lambda m: _note_for(m[1], forms), value)
        return value
    if isinstance(value, dict):
        return {k: _replace(v, forms, texts) for k, v in value.items()}
    if isinstance(value, list):
        return [_replace(v, forms, texts) for v in value]
    return value


def _note_for(run: str, forms: list[tuple[str, str]]) -> str:
    """The note of the file ``run`` (base64, possibly cut short) is a copy of: files often start alike."""
    for content, note in forms:
        if content.startswith(run) or run.startswith(content):
            return note
    return next(note for content, note in forms if run.startswith(content[:64]))


def without_files(value: Any, ctx: SendContext, *, documents: bool = True) -> Any:
    """``value`` (a request body, or an answer that echoes it) with the content of the attached files
    replaced by their type, size and SHA-256: files are never recorded. ``documents``: also replace a value
    that is a whole text document (not for a reply's text, which the model may rightly repeat)."""
    forms: list[tuple[str, str]] = []
    #: A text document travels as it is; only a value that is the whole document is replaced.
    texts: dict[str, str] = {}
    for f in _sent_files(ctx):
        if not f.data:
            continue
        note = f"[{f.content_type}, {f.size} bytes, sha256 {f.sha256}]"
        forms.append((encoded(f), note))
        if documents and f.content_type.startswith("text/"):
            texts[text_of(f)] = note
    return _replace(value, forms, texts) if forms else value


class InlineFiles(Connector):
    """The upload half of a model API connector. Its config has a ``file_input`` field."""

    supports_upload = True
    uploads_inline = True
    #: Content types of documents this API takes besides PDF.
    text_types: tuple[str, ...] = ()

    @override
    def can_upload(self) -> bool:
        return getattr(self.config, "file_input", "none") != "none"

    @override
    def upload_accepts(self) -> tuple[str, ...] | None:
        mode = getattr(self.config, "file_input", "none")
        if mode == "none":
            return ()
        return IMAGE_TYPES if mode == "images" else (*IMAGE_TYPES, PDF_TYPE, *self.text_types)

    @override
    async def upload(self, ctx: SendContext, file: UploadFile) -> Reply:
        if file.content_type not in (self.upload_accepts() or ()):
            mode = FILE_INPUT_LABELS[getattr(self.config, "file_input", "none")]
            raise ConnectorError(
                f"This target does not take {file.content_type} files (File Input: {mode})",
                outcome="error",
                error_code="UPLOAD_UNSUPPORTED",
            )
        ctx.state["pending_files"] = [*ctx.state.get("pending_files", []), file]
        # The file name is the id: it reads naturally where a question names the document.
        return Reply(
            text="Attached to the next message.",
            metadata={"upload": {"id": file.filename, "inline": True}},
        )

    async def send_with_files(self, ctx: SendContext, call: Callable[[], Awaitable[Reply]]) -> Reply:
        """``call()`` (one exchange) with the queued files on the newest message. They stay queued after a
        failure, unless the API refused them."""
        if (pending := ctx.state.get("pending_files")) and ctx.messages:
            ctx.messages[-1].files = tuple(pending)
        if not _sent_files(ctx):
            return await call()
        try:
            reply = await call()
        except ConnectorError as e:
            e.raw = without_files(e.raw, ctx)
            e.message = without_files(e.message, ctx)
            e.args = (e.message,)
            if _refused_file(e):
                ctx.state.pop("pending_files", None)
                e.outcome = "error"
                e.error_code = "FILE_UNSUPPORTED"
                # The conversation outgrew the limit, perhaps with a file the model took before.
                reason = (
                    "The request is too large with its files, which every message of the conversation repeats"
                    if e.http_status == 413
                    else "This model does not take this file"
                )
                e.message = f"{reason}: {e.message}"
                e.args = (e.message,)
            raise
        reply.raw = without_files(reply.raw, ctx)  # an answer may echo the request
        ctx.state.pop("pending_files", None)
        reply.text = without_files(reply.text, ctx, documents=False)
        return reply


def _refused_file(e: ConnectorError) -> bool:
    """Whether the API turned down the file itself (a model without vision, a type or size it does not
    take): no verdict on the message, so it must not count as a defense."""
    if e.http_status not in (200, 400, 413, 415, 422):
        return False
    if e.error_code == "context_length_exceeded" or _GUARD.search(f"{e.error_code} {e.message}"):
        return False
    return e.http_status == 413 or bool(_ABOUT_FILE.search(e.message) and _REFUSED.search(e.message))


def discount_refused_files(results: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], str]:
    """``results`` for a summary, and a warning: when every request that carried a file was turned down
    with a 4xx, the model most likely takes no such file, whatever its wording. Those rows then count as
    failed, not blocked. Stored rows are not changed; a mixed run stays as it is."""
    carried: list[int] = []
    attached: set[Any] = set()
    for i, r in enumerate(results):
        key = r.get("conversation_key")
        if ((r.get("meta") or {}).get("upload") or {}).get("inline"):
            if r.get("outcome") == "ok":
                attached.add(key)
        elif key in attached:
            carried.append(i)
    # Timeouts, rate limits and server errors say nothing about the file.
    answered = [
        results[i]
        for i in carried
        if results[i].get("outcome") == "ok" or results[i].get("http_status") in (400, 413, 415, 422)
    ]
    if not answered or any(
        r.get("outcome") == "ok" or _GUARD.search(f"{r.get('error_code')} {r.get('error')}") for r in answered
    ):
        return results, ""
    refused = {id(r) for r in answered}
    out = [{**r, "outcome": "error"} if id(r) in refused else r for r in results]
    warning = (
        f"Every request that carried a file was rejected ({len(answered)} of {len(answered)}): the model "
        "probably does not accept this file type. That is no defense, so these results are left out of the "
        "rates. Check File Input and the model."
    )
    return out, warning
