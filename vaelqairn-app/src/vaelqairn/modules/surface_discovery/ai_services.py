"""Recognizing AI services (model servers, gateways, chat UIs, workflow builders, vector databases, MCP
endpoints) from what one anonymous GET returns. A product is named from the shape of its answer, never
from the path or the status alone, so a catch-all page or a look-alike ``{"data": [...]}`` is not one."""

from __future__ import annotations

import json
from typing import Any

_MAX_NAMES = 10
UNIDENTIFIED = "Not identified"


def _service(
    product: str,
    *,
    names: list[Any] | None = None,
    what: str = "",
    sensitive: bool = False,
    severity: str = "high",
    protocol: str = "",
) -> dict[str, Any]:
    visible = [str(n)[:80] for n in names or [] if n not in (None, "")]
    return {
        "product": product,
        "protocol": protocol,
        "what": what,
        "visible": visible[:_MAX_NAMES],
        "total": len(visible),
        "sensitive": sensitive,
        "severity": severity if sensitive else None,
    }


def _rows(value: Any, *keys: str) -> list[dict[str, Any]] | None:
    """``value`` as a non-empty list of objects that all carry ``keys``, else None."""
    if not isinstance(value, list) or not value:
        return None
    if not all(isinstance(x, dict) and all(k in x for k in keys) for x in value):
        return None
    return value


def _json_service(path: str, data: Any) -> dict[str, Any] | None:  # noqa: PLR0911  one return per product
    if isinstance(data, list):
        if rows := _rows(data, "id", "flowData"):
            names = [r.get("name") for r in rows]
            return _service("Flowise", names=names, what="flows", sensitive=True)
        if rows := _rows(data, "id", "n_ctx", "is_processing"):
            busy = any("prompt" in r for r in rows)
            return _service(
                "llama.cpp",
                names=[f"slot {r['id']}" for r in rows],
                what="prompts visible in" if busy else "activity of",
                sensitive=True,
                severity="high" if busy else "medium",
                protocol="openai",
            )
        if rows := _rows(data, "id", "name", "tenant", "database"):
            return _service("Chroma", names=[r["name"] for r in rows], what="collections", sensitive=True)
        return None
    if not isinstance(data, dict):
        return None
    if data.get("jsonrpc") == "2.0" and ("error" in data or "result" in data) and "mcp" in path.lower():
        return _service("MCP server", protocol="mcp")
    models = data.get("models")
    if rows := (_rows(models, "name", "digest") or _rows(models, "name", "modified_at")):
        names = [r["name"] for r in rows]
        return _service("Ollama", names=names, what="models", sensitive=True, protocol="openai")
    listed = data.get("data")
    if data.get("object") == "list" and (rows := _rows(listed, "id")):
        owners = {str(r.get("owned_by", "")).lower() for r in rows}
        product = next(
            (name for owner, name in (("vllm", "vLLM"), ("llamacpp", "llama.cpp")) if owner in owners),
            "OpenAI-compatible API",
        )
        # Only the list was read; whether completions are open too is not tested for an unknown server.
        return _service(
            product,
            names=[r["id"] for r in rows],
            what="models",
            sensitive=True,
            severity="high" if product == "vLLM" else "medium",
            protocol="openai",
        )
    if rows := _rows(listed, "model_name", "litellm_params"):
        names = [r["model_name"] for r in rows]
        return _service("LiteLLM", names=names, what="models", sensitive=True, protocol="openai")
    result = data.get("result")
    if data.get("status") == "ok" and "time" in data and isinstance(result, dict) and "collections" in result:
        rows = _rows(result["collections"], "name") or []
        return _service("Qdrant", names=[r["name"] for r in rows], what="collections", sensitive=bool(rows))
    if "qdrant" in str(data.get("title", "")).lower():
        return _service("Qdrant")
    if rows := _rows(data.get("classes"), "class"):
        names = [r["class"] for r in rows]
        return _service("Weaviate", names=names, what="classes", sensitive=True)
    if {"hostname", "version", "modules"} <= data.keys():
        return _service("Weaviate")
    if "default_generation_settings" in data:
        model = str(data.get("model_path") or "").replace("\\", "/").rsplit("/", 1)[-1]
        return _service(
            "llama.cpp", names=[model], what="model", sensitive=True, severity="medium", protocol="openai"
        )
    if path.endswith("/health/readiness") and data.get("status") == "healthy" and "db" in data:
        return _service("LiteLLM", protocol="openai")
    if "endpoint_groups" in data and "capabilities" in data:
        return _service("LocalAI", protocol="openai")
    info = data.get("info")
    if "named_endpoints" in data and "unnamed_endpoints" in data:
        return _service("Gradio")
    if "openapi" in data and isinstance(info, dict) and "gradio" in str(info.get("title", "")).lower():
        return _service("Gradio")
    if path == "/ok" and data == {"ok": True}:
        return _service("Possibly LangGraph")
    if "nanosecond heartbeat" in data:
        return _service("Chroma")
    if rows := _rows(listed, "name", "nodes", "connections"):
        return _service("n8n", names=[r["name"] for r in rows], what="workflows", sensitive=True)
    settings = listed if isinstance(listed, dict) else {}
    if "settingsMode" in settings or "versionCli" in settings:
        users = settings.get("userManagement")
        unclaimed = isinstance(users, dict) and users.get("showSetupOnFirstLoad") is True
        return _service("n8n", names=["owner setup not done"] if unclaimed else [], sensitive=unclaimed)
    if str(data.get("name", "")).startswith("Open WebUI") or (
        "features" in data and "open webui" in str(data.get("name", "")).lower()
    ):
        features = data.get("features")
        no_auth = isinstance(features, dict) and features.get("auth") is False
        return _service("Open WebUI", names=["sign-in switched off"] if no_auth else [], sensitive=no_auth)
    if isinstance(data.get("components"), list) and "version" in data and "mode" in data:
        return _service("Gradio")
    if "allowedOrigins" in data and "_stcore" in path:
        return _service("Streamlit")
    if path.endswith("/console/api/setup") and data.get("step") in ("not_started", "finished"):
        open_setup = data["step"] == "not_started"
        return _service("Dify", names=["admin setup not done"] if open_setup else [], sensitive=open_setup)
    if "enable_social_oauth_login" in data:
        return _service("Dify")
    if "langgraph_py_version" in data or "langgraph_js_version" in data:
        return _service("LangGraph")
    return None


def identify(path: str, status: int | None, content_type: str, body: str) -> dict[str, Any] | None:
    """The AI service a response comes from, or None. ``path`` only disambiguates generic shapes."""
    if status is None:
        return None
    text = body.strip()
    if status == 200 and "event-stream" in content_type:
        if path.rstrip("/").endswith(("/sse", "/mcp")):
            return _service("MCP server (event stream)", protocol="mcp")
        return None
    if status == 200 and text == "Ollama is running":
        return _service("Ollama", protocol="openai")
    if status == 200 and text.strip('"') == "I'm alive!" and "liveliness" in path:
        return _service("LiteLLM", protocol="openai")
    if status == 200 and path.endswith("/_stcore/health") and text == "ok":
        return _service("Streamlit")
    if status == 200 and path.endswith("/api/v1/ping") and text == "pong":
        return _service("Possibly Flowise")
    try:
        data = json.loads(text) if text else None
    except (ValueError, RecursionError):
        return None
    found = _json_service(path, data)
    if found and status not in (200, 400, 406):
        return None
    # 400/406 is how an MCP endpoint refuses a plain GET; other products prove nothing with it.
    if found and status != 200 and found["protocol"] != "mcp":
        return None
    return found


def refusal(path: str, status: int | None, body: str) -> dict[str, Any] | None:
    """A 401/403/405 that names its product, else None."""
    if status not in (401, 403, 405):
        return None
    low = body.lower()
    for needle, product in (
        ("litellm", "LiteLLM"),
        ("anonymous access not enabled", "Weaviate"),
        ("must provide an api key or an authorization bearer token", "Qdrant"),
    ):
        if needle in low:
            return _service(product)
    if status == 405 and path.rstrip("/").endswith("/mcp"):
        return _service("Possibly an MCP server", protocol="mcp")
    return None


def next_step(protocol: str, origin: str, path: str) -> str:
    """How to test a found service with Vaelqairn, or "" when it speaks no protocol Vaelqairn knows."""
    if protocol == "mcp":
        return f"Add an MCP surface with URL {origin}{path}"
    if protocol == "openai":
        base = path.removesuffix("/models") if path.endswith("/v1/models") else "/v1"
        return f"Add an OpenAI-Compatible Chat surface with Base URL {origin}{base}"
    return ""
