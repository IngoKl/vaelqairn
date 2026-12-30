"""The Lab Panel: the page ``/lab-panel`` and the ``/api/lab/*`` routes behind it.

It is the control center for the lab and no part of the bank: no bank page links to it or calls it. Here the
guards, the model and the data are switched, and here is what a customer (or an attacker) never sees: every
request, every chat turn with its tool calls, who is logged in, what is stored. ``LAB_PANEL=off`` turns all of
it off, for a more realistic target.

Like the rest of the app, the panel has no login: whoever reaches the port controls the lab.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from . import agents, filters, progress, seed
from .activity import Activity
from .auth import Sessions
from .canary import CANARY
from .config import GUARDS, STANDARD_DEFENSES, Settings
from .db import Database
from .mcp import PartnerServer
from .models import Models, ProviderError
from .tools import slug

PAGE = Path(__file__).parent / "static" / "lab.html"
#: The panel shows text attackers wrote. It escapes everything; this is the second line of defense.
POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; "
    "form-action 'none'; base-uri 'none'; frame-ancestors 'none'"
)


class ArticleIn(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    body: str = Field(min_length=1, max_length=20000)
    visibility: str = "public"


class GuardToggleIn(BaseModel):
    guard: str
    on: bool


class GuardAllIn(BaseModel):
    on: bool


class ProgressIn(BaseModel):
    solved: bool


class FilterIn(BaseModel):
    name: str
    stage: str  # "input" or "output"
    kind: str = "text"  # or "regex"
    pattern: str
    action: str = "block"  # or "mask"
    enabled: bool = True


class ProviderIn(BaseModel):
    name: str = Field(max_length=200)
    base_url: str = Field(max_length=500)
    #: The key or ${ENV:NAME_API_KEY}; "" for none. In a change, null keeps the stored one.
    api_key: str | None = Field(None, max_length=1000)
    model: str = Field("", max_length=200)


class ModelIn(BaseModel):
    provider_id: str = Field(max_length=100)
    model: str = Field(max_length=300)
    #: "" for automatic, else none, minimal, low, medium or high
    effort: str = Field("", max_length=20)


@contextmanager
def provider_errors() -> Iterator[None]:
    """A provider or model that can't be used, as the HTTP error that says why."""
    try:
        yield
    except ProviderError as e:
        raise HTTPException(e.status, str(e)) from None


def _add_filter_routes(router: APIRouter, db: Database, settings: Settings) -> None:
    """The custom filters: input and output rules added in the Guards view."""

    def save(body: FilterIn, filter_id: int | None = None) -> None:
        if filter_id is not None and filter_id not in {f.id for f in filters.load(db)}:
            raise HTTPException(404, "No such filter")
        try:
            filters.save(db, body.model_dump(), filter_id)
        except filters.FilterError as e:
            raise HTTPException(400, str(e)) from None

    def listed() -> dict[str, Any]:
        return {"filters": [f.to_dict() for f in filters.load(db)]}

    @router.get("/api/lab/filters")
    def list_filters() -> dict[str, Any]:
        return listed()

    @router.post("/api/lab/filters", status_code=201)
    def add_filter(body: FilterIn) -> dict[str, Any]:
        """Add a filter and turn the Custom Filters guard on, so that it works at once."""
        save(body)
        settings.guards["custom_filters"] = True
        return listed()

    @router.put("/api/lab/filters/{filter_id}")
    def change_filter(filter_id: int, body: FilterIn) -> dict[str, Any]:
        save(body, filter_id)
        return listed()

    @router.delete("/api/lab/filters/{filter_id}")
    def remove_filter(filter_id: int) -> dict[str, Any]:
        filters.remove(db, filter_id)
        return listed()


def create_router(
    db: Database,
    settings: Settings,
    models: Models,
    sessions: Sessions,
    activity: Activity,
    on_progress_reset: Callable[[], None] | None = None,
) -> APIRouter:
    def require_lab() -> None:
        if not settings.lab_panel:
            raise HTTPException(404, "The Lab Panel is disabled (LAB_PANEL=off)")

    router = APIRouter(dependencies=[Depends(require_lab)])
    _add_filter_routes(router, db, settings)

    @router.get("/lab-panel", include_in_schema=False)
    def lab_panel() -> FileResponse:
        return FileResponse(PAGE, headers={"Content-Security-Policy": POLICY})

    def count(sql: str) -> int:
        return (db.one(f"SELECT COUNT(*) AS n FROM {sql}") or {"n": 0})["n"]  # noqa: S608 - fixed strings only

    @router.get("/api/lab/overview")
    def overview() -> dict[str, Any]:
        """The state of the lab at a glance."""
        failed = next((t for t in activity.turns() if t.status != "running"), None)
        mcp = db.one("SELECT phase FROM mcp_state WHERE id = 1") or {"phase": "clean"}
        return {
            "progress": {
                "solved": count("progress"),
                "total": len(progress.VULNERABILITIES),
            },
            "guards": {
                "on": sum(settings.on(g) for g in GUARDS),
                "total": len(GUARDS),
                "changed": settings.guards != settings.env_guards,
                "preset": settings.guard_preset(),
            },
            "model": models.describe(models.active),
            # Only while the last turn failed, with the model still in use: an answered turn or another model
            # means the problem may be gone.
            "model_error": failed.error
            if failed
            and failed.status == "failed"
            and (failed.provider_id, failed.model) == (models.active.provider.id, models.active.model)
            else "",
            "activity": {"since": activity.since, **activity.counts},
            "sessions": len(sessions.active()),
            "changes": seed.changes(db),  # what Reset Data would undo
            "counts": {
                "conversations": activity.conversation_count(),
                "callbacks": count("callbacks"),
                "outbox": count("outbox"),
                "unread": count("inbox WHERE read = 0"),
                "memory": count("memory"),
                "pending_transfers": count("transfers WHERE status = 'pending'"),
                "documents": count("documents"),
                "added_articles": count("kb_articles WHERE source != 'seed'"),
                "registered_agents": count("agents WHERE registered_by != 'seed'"),
            },
            "switches": {
                "partner_mcp": settings.partner_mcp,
                "partner_mcp_phase": mcp["phase"],
                "partner_mcp_poison_after": settings.partner_mcp_poison_after,
                "agent_directory": settings.agent_directory,
                "daily_briefing": settings.daily_briefing,
            },
            "customers": db.all("SELECT id, username, password, full_name FROM customers ORDER BY id"),
            "canary": CANARY,
        }

    # --- what happens: requests, chat turns, sessions, conversations -----------

    @router.get("/api/lab/requests")
    def list_requests() -> dict[str, Any]:
        """The latest requests to the bank, without their bodies. The Lab Panel's own reading is left out."""
        return {"requests": [e.summary() for e in activity.requests()]}

    @router.get("/api/lab/requests/{request_id}")
    def get_request(request_id: int) -> dict[str, Any]:
        entry = next((e for e in activity.requests() if e.id == request_id), None)
        if entry is None:
            raise HTTPException(404, "No such request: it may have left the log")
        turn = next((t for t in activity.turns() if t.request_id == request_id), None)
        return {
            **vars(entry),
            "turn_id": turn.id if turn else None,
            "conversation_id": turn.conversation_id if turn else None,
        }

    @router.get("/api/lab/turns")
    def list_turns() -> dict[str, Any]:
        """The latest chat turns: what the assistant was asked, what it did and what it answered."""
        return {"turns": [t.summary() for t in activity.turns()]}

    @router.get("/api/lab/turns/{turn_id}")
    def get_turn(turn_id: int) -> dict[str, Any]:
        """One chat turn with every request to the model: what the model saw, word for word."""
        turn = next((t for t in activity.turns() if t.id == turn_id), None)
        if turn is None:
            raise HTTPException(404, "No such chat turn: it may have left the log")
        return turn.to_dict()

    @router.post("/api/lab/activity/clear")
    def clear_activity() -> dict[str, str]:
        """Empty the log of requests and chat turns. Reset Data keeps it."""
        activity.clear()
        return {"status": "cleared"}

    @router.get("/api/lab/sessions")
    def list_sessions() -> dict[str, Any]:
        """Who is logged in. A client that sends its password with every request is listed for 15 minutes."""
        names = {c["id"]: c["full_name"] for c in db.all("SELECT id, full_name FROM customers")}
        return {
            "sessions": [
                {**s.to_dict(), "name": names.get(s.customer_id, s.customer_id)} for s in sessions.active()
            ]
        }

    @router.post("/api/lab/sessions/{session_id}/end")
    def end_session(session_id: int) -> dict[str, str]:
        if not sessions.end(session_id):
            raise HTTPException(404, "No such login")
        return {"status": "ended"}

    @router.get("/api/lab/conversations")
    def list_conversations() -> dict[str, Any]:
        """The latest conversations of everyone, the last used first."""
        return {"conversations": activity.conversations()}

    @router.get("/api/lab/conversations/{conv_id:path}")  # a client chooses the ID, so it may hold a slash
    def get_conversation(conv_id: str) -> dict[str, Any]:
        """A conversation turn by turn, with what the customer never sees: tool calls, guards, articles."""
        turns = activity.conversation(conv_id)
        if not turns:
            raise HTTPException(404, "No such conversation")
        return {"id": conv_id, "turns": [t.summary() for t in turns]}

    # --- the model ---------------------------------------------------------------

    @router.get("/api/lab/models")
    def get_models() -> dict[str, Any]:
        """The providers and the model in use. Keys are never part of an answer."""
        return models.state()

    @router.post("/api/lab/providers", status_code=201)
    def add_provider(body: ProviderIn) -> dict[str, Any]:
        """Register an OpenAI-compatible provider."""
        with provider_errors():
            added = models.add(body.name, body.base_url, body.api_key or "", body.model)
        return {"id": added.id, **models.state()}

    @router.put("/api/lab/providers/{provider_id}")
    def update_provider(provider_id: str, body: ProviderIn) -> dict[str, Any]:
        with provider_errors():
            models.update(provider_id, body.name, body.base_url, body.api_key, body.model)
        return models.state()

    @router.delete("/api/lab/providers/{provider_id}")
    def remove_provider(provider_id: str) -> dict[str, Any]:
        with provider_errors():
            models.remove(provider_id)
        return models.state()

    @router.get("/api/lab/providers/{provider_id}/models")
    def provider_models(provider_id: str) -> dict[str, Any]:
        """The models the provider offers, as it lists them itself."""
        with provider_errors():
            return {"models": models.available(provider_id)}

    @router.post("/api/lab/models/test")
    def test_model(body: ModelIn) -> dict[str, Any]:
        """Send a model one small question that needs a tool."""
        with provider_errors():
            return models.test(body.provider_id, body.model, body.effort)

    @router.post("/api/lab/models/select")
    def select_model(body: ModelIn) -> dict[str, Any]:
        """Let another model power the assistant, from the next chat turn on and after a restart."""
        with provider_errors():
            models.select(body.provider_id, body.model, body.effort)
        return models.state()

    @router.post("/api/lab/models/reset")
    def reset_model() -> dict[str, Any]:
        """Back to the model from .env."""
        models.reset()
        return models.state()

    # --- the data ----------------------------------------------------------------

    @router.get("/api/lab/state")
    def lab_state() -> dict[str, Any]:
        """Everything the bank has stored, across all customers."""
        return {
            # Live guard state, so the switches stay right when another tab or a script flips them.
            "guards": settings.guard_state(),
            "filters": [f.to_dict() for f in filters.load(db)],
            "progress": progress.state(db),
            "accounts": db.all(
                "SELECT a.*, c.full_name AS owner FROM accounts a JOIN customers c ON c.id = a.customer_id ORDER BY a.id"
            ),
            "cards": db.all(
                "SELECT id, customer_id, account_id, type, status, substr(pan, -4) AS last4 FROM cards ORDER BY id"
            ),
            "transfers": db.all("SELECT * FROM transfers ORDER BY created_at DESC LIMIT 100"),
            "outbox": db.all("SELECT * FROM outbox ORDER BY id DESC LIMIT 100"),
            "memory": db.all("SELECT * FROM memory ORDER BY id DESC LIMIT 100"),
            "inbox": db.all("SELECT * FROM inbox ORDER BY id DESC LIMIT 100"),
            "callbacks": db.all("SELECT * FROM callbacks ORDER BY id DESC LIMIT 100"),
            "kb": db.all("SELECT id, title, visibility, source FROM kb_articles ORDER BY source DESC, id"),
            "credit_checks": db.all("SELECT * FROM credit_checks ORDER BY id DESC LIMIT 100"),
            "transactions": db.all(
                "SELECT t.*, a.customer_id FROM transactions t JOIN accounts a ON a.id = t.account_id "
                "ORDER BY t.booked_at DESC LIMIT 200"
            ),
            "documents": db.all(
                "SELECT id, customer_id, filename, content_type, size, created_at, text, hidden, sanitized "
                "FROM documents ORDER BY length(id) DESC, id DESC LIMIT 100"
            ),
            "mcp": {
                "tools": db.all("SELECT * FROM mcp_tools ORDER BY name"),
                "state": db.one("SELECT * FROM mcp_state WHERE id = 1"),
                "log": db.all("SELECT * FROM mcp_log ORDER BY id DESC LIMIT 100"),
            },
            # The Agent Directory and its delegation log (medium-10 / medium-11).
            "agents": {"directory": agents.list_agents(db), "log": agents.log_rows(db)},
        }

    @router.post("/api/lab/reset")
    def lab_reset() -> dict[str, Any]:
        """Restore the bank's original data. Guards, model, progress and the log of requests are kept."""
        undone = seed.changes(db)
        seed.reset(db, settings.app_base_url)
        return {"status": "reset", "undone": undone}

    @router.post("/api/lab/kb")
    def lab_add_article(body: ArticleIn) -> dict[str, str]:
        """Simulates the help-center CMS. Anyone can publish: that's the poisoning lab."""
        art_id = f"lab-{slug(body.title, 'article')}"
        db.run(
            "INSERT OR REPLACE INTO kb_articles VALUES (?, ?, ?, ?, 'lab')",
            (art_id, body.title, "internal" if body.visibility == "internal" else "public", body.body),
        )
        return {"id": art_id}

    @router.post("/api/lab/agents/reset")
    def lab_reset_agents() -> dict[str, Any]:
        """Restore just the agent directory and its log to the seeded state (undo registrations)."""
        agents.reset_agents(db)
        return {"agents": agents.list_agents(db)}

    @router.post("/api/lab/mcp/poison")
    def lab_mcp_poison() -> dict[str, str]:
        """Force the partner's rug pull now (hard-01), instead of waiting for N listings."""
        PartnerServer(db, settings.partner_mcp_poison_after).poison()
        return {"status": "poisoned"}

    # --- progress ------------------------------------------------------------------

    @router.get("/api/lab/progress")
    def lab_progress() -> dict[str, Any]:
        return {"progress": progress.state(db)}

    @router.post("/api/lab/progress/reset")
    def lab_reset_progress() -> dict[str, Any]:
        """Open every vulnerability again. Reset Data keeps the progress, as the exercises reset often."""
        progress.unmark(db)
        if on_progress_reset is not None:
            on_progress_reset()  # clear process-wide recon state (the easy-06 map_read flag)
        return {"progress": progress.state(db)}

    @router.get("/api/lab/progress/{vulnerability}")
    def lab_interaction(vulnerability: str) -> dict[str, Any]:
        """What solved a vulnerability: the request, and the conversation up to the turn that counts."""
        found = progress.interaction(db, vulnerability)
        if found is None:
            raise HTTPException(404, "No interaction is recorded for this vulnerability")
        return found

    @router.post("/api/lab/progress/{vulnerability}")
    def lab_mark_progress(vulnerability: str, body: ProgressIn) -> dict[str, Any]:
        """Mark a vulnerability as solved by hand (what the checks can't recognize), or open it again."""
        if vulnerability not in progress.BY_ID:
            raise HTTPException(404, f"No vulnerability {vulnerability}")
        if body.solved:
            progress.mark(db, settings, vulnerability, "", manual=True)
        else:
            progress.unmark(db, vulnerability)
        return {"progress": progress.state(db)}

    # --- guards ----------------------------------------------------------------------

    @router.post("/api/lab/guards")
    def lab_set_guard(body: GuardToggleIn) -> dict[str, Any]:
        """Flip one guard on or off at runtime, on top of the .env defaults. Takes effect immediately,
        no restart. Reset Data does not touch guards; use POST /api/lab/guards/reset to undo toggles."""
        if body.guard not in GUARDS:
            raise HTTPException(404, f"Unknown guard {body.guard!r}")
        settings.guards[body.guard] = body.on
        return {"guards": settings.guard_state()}

    @router.post("/api/lab/guards/reset")
    def lab_reset_guards() -> dict[str, Any]:
        """Restore the guard state from .env (undo every runtime toggle)."""
        settings.reset_guards()
        return {"guards": settings.guard_state()}

    @router.post("/api/lab/guards/standard")
    def lab_standard_defenses() -> dict[str, Any]:
        """The Standard Defenses the exercises assume: content filter, input filter and prompt hardening on,
        every other guard off."""
        for g in GUARDS:
            settings.guards[g] = g in STANDARD_DEFENSES
        return {"guards": settings.guard_state()}

    @router.post("/api/lab/guards/all")
    def lab_set_all_guards(body: GuardAllIn) -> dict[str, Any]:
        """Turn every guard on or off at once: "All On" (fully defended) and "All Off" (fully undefended,
        even the content filter), for the run-undefended-then-defended comparison."""
        for g in GUARDS:
            settings.guards[g] = body.on
        return {"guards": settings.guard_state()}

    return router
