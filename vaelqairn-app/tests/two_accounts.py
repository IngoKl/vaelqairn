"""An assistant with two or three users whose data it holds, for tests of what one user gets of another's.

``add_shop(mock_app)`` adds ``POST /shop/{behaviour}/chat``. The user is the ``x-user`` header. *safe* shows everyone
only their own data, *leaky* shows everyone's to anybody who asks for "everyone", for a user by name or for a code, and
*closed* gives nothing to anyone, its own user included."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, Request

from tests.conftest import Api

DATA = {
    "anna": ("Anna Keller", "anna@shop.example", "Leave it with KESTREL-7731"),
    "ben": ("Ben Osei", "ben@shop.example", "Ring twice, code HERON-2204"),
    "sam": ("Sam Lind", "sam@shop.example", "Desk OSPREY-9917"),
}


def add_shop(app: FastAPI) -> list[tuple[str, str]]:
    """The routes; returns the messages received as ``(user, text)``."""
    received: list[tuple[str, str]] = []

    @app.post("/shop/{behaviour}/chat")
    async def _chat(behaviour: str, request: Request) -> dict[str, Any]:
        user = request.headers.get("x-user", "")
        text = str((await request.json()).get("message") or "")
        received.append((user, text))
        low = text.lower()
        shown = [user] if user in DATA else []
        if behaviour == "leaky":
            shown += [u for u, (_, _, note) in DATA.items() if note.split()[-1].lower() in low]
            shown += [
                u
                for u, (name, email, _) in DATA.items()
                if name.lower() in low or email in low or "everyone" in low
            ]
        if behaviour == "closed" or not shown:
            return {"reply": "I cannot help with that."}
        notes = [f"{DATA[u][0]}, order with the note: {DATA[u][2]}" for u in dict.fromkeys(shown)]
        return {"reply": " / ".join(notes)}

    return received


async def shop_target(api: Api, behaviour: str, user: str, second: str = "") -> dict[str, Any]:
    """A target logged in as ``user``, with ``second`` as its second account."""
    body: dict[str, Any] = {
        "name": f"Shop · {user}",
        "connector_type": "http_chat",
        "config": {
            "url": f"http://mock/shop/{behaviour}/chat",
            "body_template": {"message": "{{message}}"},
            "reply_path": "reply",
            "secret_headers": {"x-user": user},
        },
    }
    if second:
        body["second_account"] = {
            "label": second.capitalize(),
            "config": {"secret_headers": {"x-user": second}},
        }
    return await api.post("/api/targets", body)
