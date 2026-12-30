"""App-wide settings accessor (a single ``app`` row in the ``settings`` table) and the rule for which
targets can serve as a helper (judge, attacker, observer, embeddings).

Lives outside ``api`` so the engine can read it without importing the API package (which would be a
circular import through ``api.runs`` → ``engine.launch``)."""

from __future__ import annotations

from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn import registry
from vaelqairn.models import Setting, Target
from vaelqairn.schemas import AppSettings
from vaelqairn.surfaces import CONVERSATIONAL, KIND_LABELS, Surface, primary_surface, ref_target_id

APP_KEY = "app"

#: Per-run target fields that inherit an app default when the user leaves them empty.
DEFAULTED_TARGET_FIELDS = (
    "judge_target_id",
    "embedding_target_id",
    "attacker_target_id",
    "planner_target_id",  # Autopilot's; no module has such a parameter
)
#: Connectors whose targets serve an OpenAI-compatible ``/embeddings`` endpoint (the frontend's
#: ``EMBEDDING_CONNECTORS`` is the same list).
EMBEDDING_CONNECTORS = ("openai_chat",)


async def load_app_settings(s: AsyncSession) -> AppSettings:
    row = await s.get(Setting, APP_KEY)
    return AppSettings.model_validate(row.value if row else {})


async def save_app_settings(s: AsyncSession, settings: AppSettings) -> None:
    row = await s.get(Setting, APP_KEY)
    if row is None:
        s.add(Setting(key=APP_KEY, value=settings.model_dump(mode="json")))
    else:
        row.value = settings.model_dump(mode="json")


async def clear_target_defaults(s: AsyncSession, target_id: str) -> None:
    """Called when a target is deleted: app defaults that pointed at it become empty."""
    current = await load_app_settings(s)
    stale = [
        f for f in DEFAULTED_TARGET_FIELDS if (v := getattr(current, f)) and ref_target_id(v) == target_id
    ]
    if stale:
        await save_app_settings(s, current.model_copy(update=dict.fromkeys(stale)))


def helper_target_problem(param: str, target: Target, surface: Surface | None = None) -> str | None:
    """Why ``target`` (its ``surface``, default the primary) can't serve the helper parameter ``param``
    (judge, attacker, observer, embeddings), or ``None``. A sentence that follows the target's name
    ("'Bot' is not an OpenAI-compatible target, …"). Checked when a default is saved on the Settings
    page and at launch: otherwise every helper call fails during the run."""
    surface = surface or primary_surface(target)
    if surface.connector_type not in registry.CONNECTORS:
        return f"uses the connector '{surface.connector_type}', which is not installed."
    if "embedding" in param:
        if surface.connector_type not in EMBEDDING_CONNECTORS:
            return "is not an OpenAI-compatible target, so it cannot serve /embeddings."
        return None
    if surface.kind not in CONVERSATIONAL:
        what = (
            "an MCP server endpoint"
            if surface.kind == "mcp"
            else f"a {KIND_LABELS.get(surface.kind, surface.kind)}"
        )
        return f"is {what}, not a chat system, so it cannot answer prompts. Pick a chat target."
    return None
