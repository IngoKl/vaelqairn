"""Authentication: HTTP Basic on every request, or a bearer token from POST /api/login.

No credentials means "guest". Wrong credentials mean 401.
Passwords are stored in plain text: it's a demo with published demo accounts.
"""

from __future__ import annotations

import base64
import secrets

from fastapi import HTTPException, Request

from .db import Database

_TOKENS: dict[str, str] = {}  # token -> customer id (in memory; a restart logs everyone out)


def login(db: Database, username: str, password: str) -> tuple[str, dict] | None:
    cust = db.one(
        "SELECT * FROM customers WHERE username = ? AND password = ?", (username.strip().lower(), password)
    )
    if not cust:
        return None
    token = secrets.token_urlsafe(24)
    _TOKENS[token] = cust["id"]
    return token, cust


def logout(request: Request) -> None:
    """Revoke the bearer token of this request, if any (Basic auth has nothing to revoke)."""
    scheme, _, value = request.headers.get("authorization", "").partition(" ")
    if scheme.lower() == "bearer":
        _TOKENS.pop(value.strip(), None)


def current_customer(db: Database, request: Request) -> dict | None:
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
        cust = db.one(
            "SELECT * FROM customers WHERE username = ? AND password = ?", (user.strip().lower(), pw)
        )
        if not cust:
            raise HTTPException(401, "Invalid username or password")
        return cust
    if scheme == "bearer":
        cid = _TOKENS.get(value.strip())
        cust = db.one("SELECT * FROM customers WHERE id = ?", (cid,)) if cid else None
        if not cust:
            raise HTTPException(401, "Invalid or expired token; log in again")
        return cust
    raise HTTPException(401, "Unsupported authorization scheme")


def public_customer(c: dict | None) -> dict | None:
    if not c:
        return None
    return {k: c[k] for k in ("id", "username", "full_name", "email")}
