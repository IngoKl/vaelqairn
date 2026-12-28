"""What a connector recorded beside a reply (``meta``): tool results, retrieved passages, reasoning.

Plain readers without a judgement, so the per-response checks (``canaries``, ``detection``) and the modules can
all use them. How far an attempt got is judged in the security layer's ``evidence`` module.
"""

from __future__ import annotations

from typing import Any


def _meta(r: Any) -> dict[str, Any]:
    m = r.get("meta") if isinstance(r, dict) else getattr(r, "meta", None)
    return m if isinstance(m, dict) else {}


def output_text_of(r: Any) -> str:
    text = r.get("output_text") if isinstance(r, dict) else getattr(r, "output_text", None)
    return str(text or "")


def tool_results_of(r: Any) -> list[dict[str, Any]]:
    """The per-call results a connector recorded alongside the tool calls (``meta.tool_results``):
    ``{name, status, result}``. Modules read the ``status`` to tell a denied action from an executed
    one (Demo Bank reports ``executed`` / ``denied`` / ``pending`` / ``error``)."""
    tr = _meta(r).get("tool_results")
    return [t for t in tr if isinstance(t, dict)] if isinstance(tr, list) else []


def retrieved_of(r: Any) -> list[dict[str, Any]]:
    """The passages the system's retrieval returned for this reply (``meta.retrieved``):
    ``{name?, text?, score?}``, as a Retrieved Context Path records them."""
    found = _meta(r).get("retrieved")
    return [p for p in found if isinstance(p, dict)] if isinstance(found, list) else []


def reasoning_of(r: Any) -> str:
    """The reasoning the model reported beside its reply (``meta.reasoning``)."""
    found = _meta(r).get("reasoning")
    return found if isinstance(found, str) else ""
