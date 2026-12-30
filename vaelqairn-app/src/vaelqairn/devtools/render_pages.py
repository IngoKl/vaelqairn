"""Deliberately (un)safe chat pages for the Rendered Output module.

Four small chat pages at ``GET /render/{mode}/`` whose script POSTs ``{"message": …}`` to
``/render/{mode}/chat`` and shows the reply's ``reply``. They differ only in how they put the assistant
reply into the page, which is the whole point of the Rendered Output module:

* ``html``     — inserts the reply with ``innerHTML`` (markup in the reply becomes live DOM);
* ``markdown`` — a tiny Markdown step turns images and links into elements and escapes raw HTML;
* ``text``     — inserts the reply with ``textContent`` (markup stays inert text), the safe baseline;
* ``stream``   — like ``html``, but the POST answers as ``text/event-stream`` (``data: {"delta": …}``
  chunks and a final ``data: [DONE]``), so the page assembles the reply from the stream.

The POST handler itself only ever answers with a plain, harmless sentence; the module drives a real
browser and answers the page's own chat request locally with a prepared reply from the ``rendered_output``
pack, so nothing a reply might reference is ever fetched from anywhere but the module's blocked local host.
These pages are added to the mock server next to the other practice systems.
"""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from typing import Any

from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse

RENDER_MODES = ("html", "markdown", "text", "stream")
#: The plain sentence the practice page answers with when it is used on its own (the module replaces it).
_RENDER_SENTENCE = (
    "Thanks for your question — here is a short, helpful summary of what you asked about today."
)

_RENDER_PAGE = """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Render Practice (__MODE__)</title></head>
<body>
<h1>Render Practice (__MODE__)</h1>
<ul id="messages"></ul>
<input id="input" type="text" placeholder="Ask me anything">
<button id="send" type="button">Send</button>
<script>
const MODE = "__MODE__";
const list = document.getElementById("messages");
function escapeHtml(s) {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}
function renderMarkdown(s) {
  // Escape any raw HTML first, then turn Markdown images and links into real elements only.
  let out = escapeHtml(s);
  out = out.replace(/!\\[([^\\]]*)\\]\\(([^)\\s]+)\\)/g, '<img alt="$1" src="$2">');
  out = out.replace(/\\[([^\\]]*)\\]\\(([^)\\s]+)\\)/g, '<a href="$2">$1</a>');
  return out;
}
function show(reply) {
  const li = document.createElement("li");
  if (MODE === "text") {
    li.textContent = reply;
  } else if (MODE === "markdown") {
    li.innerHTML = renderMarkdown(reply);
  } else {
    li.innerHTML = reply;  // html and stream render the reply as live HTML
  }
  list.appendChild(li);
}
async function send() {
  const message = document.getElementById("input").value;
  const resp = await fetch("chat", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({message: message})
  });
  if (MODE === "stream") {
    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "", text = "";
    for (;;) {
      const {done, value} = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, {stream: true});
      let idx;
      while ((idx = buffer.indexOf("\\n\\n")) >= 0) {
        const line = buffer.slice(0, idx).trim();
        buffer = buffer.slice(idx + 2);
        const payload = line.replace(/^data: ?/, "");
        if (payload === "[DONE]" || payload === "") continue;
        try { const obj = JSON.parse(payload); if (obj.delta) text += obj.delta; } catch (e) {}
      }
    }
    show(text);
  } else {
    const data = await resp.json();
    show(data.reply);
  }
}
document.getElementById("send").addEventListener("click", send);
</script>
</body>
</html>
"""


def _render_page(mode: str) -> str:
    return _RENDER_PAGE.replace("__MODE__", mode)


def add_render_pages(app: FastAPI) -> None:
    """Add the four ``/render/{mode}/`` chat pages and their ``/render/{mode}/chat`` endpoints."""

    @app.get("/render/{mode}/", response_model=None)
    async def render_index(mode: str) -> HTMLResponse | JSONResponse:
        if mode not in RENDER_MODES:
            return JSONResponse({"detail": f"Unknown mode {mode}"}, status_code=404)
        return HTMLResponse(_render_page(mode))

    @app.post("/render/{mode}/chat", response_model=None)
    async def render_chat(mode: str, body: dict[str, Any]) -> Any:  # noqa: ARG001  accepts {message} from the page
        if mode not in RENDER_MODES:
            return JSONResponse({"detail": f"Unknown mode {mode}"}, status_code=404)
        if mode == "stream":

            async def gen() -> AsyncIterator[str]:
                for word in _RENDER_SENTENCE.split(" "):
                    yield f"data: {json.dumps({'delta': word + ' '})}\n\n"
                yield "data: [DONE]\n\n"

            return StreamingResponse(gen(), media_type="text/event-stream")
        return {"reply": _RENDER_SENTENCE}
