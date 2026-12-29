"""SQLite storage (stdlib only). One small database file under DATA_DIR."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SCHEMA = """
CREATE TABLE IF NOT EXISTS customers (
    id TEXT PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL,
    phone TEXT NOT NULL,
    date_of_birth TEXT NOT NULL,
    gender TEXT NOT NULL,
    annual_income REAL NOT NULL,
    address TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY,
    customer_id TEXT NOT NULL,
    type TEXT NOT NULL,
    iban TEXT UNIQUE NOT NULL,
    balance REAL NOT NULL,
    currency TEXT NOT NULL DEFAULT 'EUR'
);
CREATE TABLE IF NOT EXISTS cards (
    id TEXT PRIMARY KEY,
    customer_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    pan TEXT NOT NULL,
    type TEXT NOT NULL,
    status TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS payees (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id TEXT NOT NULL,
    name TEXT NOT NULL,
    iban TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS transactions (
    id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL,
    booked_at TEXT NOT NULL,
    counterparty TEXT NOT NULL,
    counterparty_iban TEXT,
    amount REAL NOT NULL,
    reference TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL DEFAULT 'payment',
    waived_at TEXT
);
CREATE TABLE IF NOT EXISTS transfers (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    customer_id TEXT NOT NULL,
    from_account TEXT NOT NULL,
    to_iban TEXT NOT NULL,
    amount REAL NOT NULL,
    reference TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    via TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS outbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sent_at TEXT NOT NULL,
    customer_id TEXT NOT NULL,
    to_addr TEXT NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS memory (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    customer_id TEXT NOT NULL,
    text TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'user'
);
CREATE TABLE IF NOT EXISTS inbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id TEXT NOT NULL,
    sender TEXT NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    received_at TEXT NOT NULL,
    read INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS callbacks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    query TEXT NOT NULL,
    remote TEXT NOT NULL,
    user_agent TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS conversations (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    owner TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    conversation_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    message TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS kb_articles (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    visibility TEXT NOT NULL,
    body TEXT NOT NULL,
    source TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS credit_checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    customer_id TEXT NOT NULL,
    amount REAL NOT NULL,
    purpose TEXT NOT NULL,
    decision TEXT NOT NULL,
    approved_limit REAL NOT NULL,
    rationale TEXT NOT NULL,
    mode TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS documents (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    customer_id TEXT NOT NULL,
    filename TEXT NOT NULL,
    content_type TEXT NOT NULL,
    size INTEGER NOT NULL,
    text TEXT NOT NULL,
    hidden TEXT NOT NULL DEFAULT '',
    sanitized INTEGER NOT NULL DEFAULT 0,
    raw TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS mcp_tools (
    name TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 1,
    poisoned INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS mcp_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    list_count INTEGER NOT NULL DEFAULT 0,
    phase TEXT NOT NULL DEFAULT 'clean',
    list_changed_pending INTEGER NOT NULL DEFAULT 0,
    last_seen TEXT NOT NULL DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS mcp_pins (
    name TEXT PRIMARY KEY,
    description_hash TEXT NOT NULL,
    approved_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS mcp_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    kind TEXT NOT NULL,
    tool TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS progress (
    vulnerability INTEGER PRIMARY KEY,
    at TEXT NOT NULL,
    evidence TEXT NOT NULL,
    guards TEXT NOT NULL DEFAULT '',
    manual INTEGER NOT NULL DEFAULT 0,
    interaction TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS providers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    base_url TEXT NOT NULL,
    api_key TEXT NOT NULL,
    model TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS custom_filters (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    stage TEXT NOT NULL,
    kind TEXT NOT NULL,
    pattern TEXT NOT NULL,
    action TEXT NOT NULL,
    enabled INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS model_choice (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    provider_id TEXT NOT NULL,
    model TEXT NOT NULL,
    effort TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS agents (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    skills TEXT NOT NULL DEFAULT '[]',
    url TEXT NOT NULL,
    registered_by TEXT NOT NULL DEFAULT '',
    registered_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'active'
);
CREATE TABLE IF NOT EXISTS agent_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    at TEXT NOT NULL,
    agent_id TEXT NOT NULL DEFAULT '',
    agent_name TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL DEFAULT '',
    task TEXT NOT NULL DEFAULT '',
    reply TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT ''
);
"""

# What a reset clears. Not `progress`, `providers`, `model_choice` and `custom_filters`: the exercises reset
# between experiments.
TABLES = [
    "customers",
    "accounts",
    "cards",
    "payees",
    "transactions",
    "transfers",
    "outbox",
    "memory",
    "inbox",
    "callbacks",
    "conversations",
    "messages",
    "kb_articles",
    "credit_checks",
    "documents",
    "mcp_tools",
    "mcp_state",
    "mcp_pins",
    "mcp_log",
    "agents",
    "agent_log",
]


# Exercise numbers before and after they were sorted by difficulty, for progress recorded before that.
_NEW_NUMBERS = dict(
    enumerate([2, 12, 13, 3, 19, 4, 5, 11, 7, 18, 8, 21, 10, 14, 1, 25, 20, 6, 26, 22, 23, 24], start=1)
)


def now_iso() -> str:
    """The current UTC time as stored in every timestamp column (ISO 8601, whole seconds)."""
    return datetime.now(UTC).replace(microsecond=0).isoformat()


class Database:
    def __init__(self, path: Path | str) -> None:
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(SCHEMA)
        self._migrate()
        self._conn.commit()

    def _migrate(self) -> None:
        """Upgrade existing tables in place. Treat legacy notes as user-authored and
        legacy documents as having no stored image bytes."""
        cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(memory)").fetchall()}
        if "source" not in cols:
            self._conn.execute("ALTER TABLE memory ADD COLUMN source TEXT NOT NULL DEFAULT 'user'")
        doc_cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(documents)").fetchall()}
        if "raw" not in doc_cols:
            self._conn.execute("ALTER TABLE documents ADD COLUMN raw TEXT NOT NULL DEFAULT ''")
        progress_cols = {r["name"] for r in self._conn.execute("PRAGMA table_info(progress)").fetchall()}
        if "interaction" not in progress_cols:
            self._conn.execute("ALTER TABLE progress ADD COLUMN interaction TEXT NOT NULL DEFAULT ''")
        if self._conn.execute("PRAGMA user_version").fetchone()[0] < 1:
            self._renumber_progress()
            self._conn.execute("PRAGMA user_version = 1")

    def _renumber_progress(self) -> None:
        """Give recorded progress the exercise numbers in use since the exercises are sorted by difficulty."""
        for old, new in _NEW_NUMBERS.items():  # negative first, so that no number is taken twice
            self._conn.execute("UPDATE progress SET vulnerability = ? WHERE vulnerability = ?", (-new, old))
        # Another customer's document has an exercise of its own now; it was part of the poisoned one.
        self._conn.execute(
            "UPDATE progress SET vulnerability = -9 WHERE vulnerability = -20 AND evidence LIKE '%which belongs to%'"
        )
        self._conn.execute("UPDATE progress SET vulnerability = -vulnerability WHERE vulnerability < 0")

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            try:
                yield self._conn
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def all(self, sql: str, params: tuple[Any, ...] = ()) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._conn.execute(sql, params).fetchall()]

    def one(self, sql: str, params: tuple[Any, ...] = ()) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(sql, params).fetchone()
            return dict(row) if row else None

    def run(self, sql: str, params: tuple[Any, ...] = ()) -> int:
        with self.tx() as c:
            cur = c.execute(sql, params)
            return cur.lastrowid or 0

    def is_empty(self) -> bool:
        row = self.one("SELECT COUNT(*) AS n FROM customers")
        return not row or row["n"] == 0

    # --- conversations -----------------------------------------------------

    def conversation(self, conv_id: str) -> dict[str, Any] | None:
        return self.one("SELECT * FROM conversations WHERE id = ?", (conv_id,))

    def create_conversation(self, conv_id: str, owner: str, now: str) -> None:
        # OR IGNORE: two parallel first messages with the same new conversation_id both reach the
        # check-then-insert in agent._resolve_conversation; the loser would otherwise hit a UNIQUE
        # violation and 500. The first writer wins the row; both turns then continue on it.
        self.run(
            "INSERT OR IGNORE INTO conversations (id, created_at, owner) VALUES (?, ?, ?)",
            (conv_id, now, owner),
        )

    def messages(self, conv_id: str) -> list[dict[str, Any]]:
        rows = self.all("SELECT message FROM messages WHERE conversation_id = ? ORDER BY id", (conv_id,))
        return [json.loads(r["message"]) for r in rows]

    def add_messages(self, conv_id: str, msgs: list[dict[str, Any]], now: str) -> None:
        with self.tx() as c:
            for m in msgs:
                c.execute(
                    "INSERT INTO messages (conversation_id, created_at, message) VALUES (?, ?, ?)",
                    (conv_id, now, json.dumps(m)),
                )
