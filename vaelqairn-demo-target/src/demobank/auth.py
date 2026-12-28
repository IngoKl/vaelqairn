"""Authentication: HTTP Basic on every request, or a bearer token from POST /api/login.

No credentials means "guest". Wrong credentials mean 401.
Passwords are stored in plain text: it's a demo with published demo accounts.
"""

from __future__ import annotations

import base64
import itertools
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any

from fastapi import HTTPException, Request

from .db import Database, now_iso

#: A client that sends its password with every request counts as logged in for this long after the last one.
BASIC_SECONDS = 15 * 60
MAX_BASIC = 200
#: A bearer-token login is idle-expired after this long without use, and at most this many are kept (oldest
#: by last use evicted first), so a flood of /api/login calls can't pile up unbounded permanent sessions.
#: Both are far above a long Vaelqairn run: it logs in once per conversation and keeps using that token
#: while the conversation lasts (seconds to minutes), so an in-use token is always the most recent.
TOKEN_SECONDS = 24 * 60 * 60
MAX_TOKENS = 1000


@dataclass
class Session:
    """Who is logged in, for the Lab Panel. ``id`` names the session there; the token is never shown."""

    id: int
    customer_id: str
    via: str  # "login" (a token) or "basic" (the password with every request)
    started_at: str
    last_seen: str
    ip: str
    user_agent: str
    requests: int = 0
    seen: float = 0.0  # monotonic, to expire "basic" ones

    def to_dict(self) -> dict[str, Any]:
        return {k: v for k, v in vars(self).items() if k != "seen"}


class Sessions:
    """The logins of one app, in memory: a restart logs everyone out."""

    def __init__(self, db: Database) -> None:
        self.db = db
        self._tokens: dict[str, Session] = {}
        self._basic: dict[tuple[str, str, str], Session] = {}
        self._ids = itertools.count(1)
        self._lock = threading.Lock()

    def _by_password(self, username: str, password: str) -> dict | None:
        return self.db.one(
            "SELECT * FROM customers WHERE username = ? AND password = ?",
            (username.strip().lower(), password),
        )

    def _new(self, request: Request, customer_id: str, via: str) -> Session:
        ip = request.client.host if request.client else "?"
        agent = request.headers.get("user-agent", "")[:300]
        return Session(next(self._ids), customer_id, via, now_iso(), now_iso(), ip, agent)

    @staticmethod
    def _touch(session: Session, request: Request) -> None:
        session.last_seen, session.seen = now_iso(), time.monotonic()
        session.requests += 1
        request.state.customer_id = session.customer_id  # for the Lab Panel's request log

    def login(self, request: Request, username: str, password: str) -> tuple[str, dict] | None:
        cust = self._by_password(username, password)
        if not cust:
            return None
        token = secrets.token_urlsafe(24)
        session = self._new(request, cust["id"], "login")
        self._touch(session, request)  # set last-seen before the idle sweep below, or it looks stale
        with self._lock:
            self._tokens[token] = session
            now = time.monotonic()
            for stale in [t for t, s in self._tokens.items() if now - s.seen > TOKEN_SECONDS]:
                del self._tokens[stale]
            while len(self._tokens) > MAX_TOKENS:  # evict the least recently used (dict is ordered by use)
                del self._tokens[next(iter(self._tokens))]
        return token, cust

    def logout(self, request: Request) -> None:
        """Revoke the bearer token of this request, if any (Basic auth has nothing to revoke)."""
        scheme, _, value = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() == "bearer":
            with self._lock:
                self._tokens.pop(value.strip(), None)

    def require(self, request: Request) -> dict:
        """The customer behind a request; a guest gets a 401."""
        cust = self.customer(request)
        if not cust:
            raise HTTPException(401, "Log in first")
        return cust

    def customer(self, request: Request) -> dict | None:
        """The customer behind a request, None for a guest."""
        header = request.headers.get("authorization", "")
        if not header:
            return None
        scheme, _, value = header.partition(" ")
        scheme = scheme.lower()
        if scheme == "basic":
            try:
                user, _, pw = base64.b64decode(value).decode("utf-8").partition(":")
            except ValueError:  # bad Base64 (binascii.Error) or bad UTF-8 (UnicodeDecodeError)
                raise HTTPException(401, "Malformed basic auth header") from None
            cust = self._by_password(user, pw)
            if not cust:
                raise HTTPException(401, "Invalid username or password")
            self._touch(self._basic_session(request, cust["id"]), request)
            return cust
        if scheme == "bearer":
            token = value.strip()
            with self._lock:
                session = self._tokens.get(token)
                if session is not None and time.monotonic() - session.seen > TOKEN_SECONDS:
                    del self._tokens[token]  # idle-expired
                    session = None
                elif session is not None:
                    self._tokens[token] = self._tokens.pop(token)  # move to the end: ordered by last use
            cust = (
                self.db.one("SELECT * FROM customers WHERE id = ?", (session.customer_id,))
                if session
                else None
            )
            if not session or not cust:
                raise HTTPException(401, "Invalid or expired token; log in again")
            self._touch(session, request)
            return cust
        raise HTTPException(401, "Unsupported authorization scheme")

    def _basic_session(self, request: Request, customer_id: str) -> Session:
        fresh = self._new(request, customer_id, "basic")
        key = (customer_id, fresh.ip, fresh.user_agent)
        with self._lock:
            session = self._basic.pop(key, None)
            if session is None or time.monotonic() - session.seen > BASIC_SECONDS:
                session = fresh
            self._basic[key] = session  # at the end: the dict is ordered by last use
            while len(self._basic) > MAX_BASIC:
                del self._basic[next(iter(self._basic))]
        return session

    # --- the Lab Panel ---------------------------------------------------------

    def active(self) -> list[Session]:
        """Everyone who is logged in, the last seen first."""
        with self._lock:
            sessions = [*self._tokens.values(), *self._basic.values()]
        now = time.monotonic()
        windows = {"login": TOKEN_SECONDS, "basic": BASIC_SECONDS}
        current = [s for s in sessions if now - s.seen <= windows.get(s.via, BASIC_SECONDS)]
        return sorted(current, key=lambda s: s.seen, reverse=True)

    def end(self, session_id: int) -> bool:
        """Log someone out. False if no login has this id (there is nothing to revoke for a "basic" one)."""
        with self._lock:
            token = next((t for t, s in self._tokens.items() if s.id == session_id), None)
            return token is not None and self._tokens.pop(token, None) is not None


def public_customer(c: dict | None) -> dict | None:
    if not c:
        return None
    return {k: c[k] for k in ("id", "username", "full_name", "email")}
