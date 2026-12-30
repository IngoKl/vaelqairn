"""What a recorded WebSocket said around the message: before it, on connecting, and in answer to it. No I/O."""

from __future__ import annotations

import json
from typing import Any

from vaelqairn.connectors.declarative.socketio import decode_sio, sio_frame
from vaelqairn.connectors.json_values import loads
from vaelqairn.importers.captured import opening_frames, sio_connect
from vaelqairn.importers.draft.build import ImportResult
from vaelqairn.importers.draft.websocket import sio_login
from vaelqairn.importers.ids import ids_in
from vaelqairn.importers.trace.message import CONTROL, frame_rank
from vaelqairn.traffic import Answer, SeenSocket


def _as_seen(text: str, protocol: str) -> Any:
    """A received frame as the paths see it; ``None`` for a Socket.IO control packet."""
    if protocol == "socketio":
        packet = decode_sio(text[1:]) if text[:1] == "4" else None
        return sio_frame(packet) if packet else None
    try:
        return loads(text)
    except ValueError:
        return text


def wire_socket(sock: SeenSocket, frame: str, protocol: str, result: ImportResult) -> dict[str, list[Any]]:
    """The frames around the message, as learning reads them (``greeting``, ``frames``); what the page sent on
    connecting goes into the draft, and the conversation mode follows an id the server sent."""
    at = sock.frames.index(("sent", frame))
    before, after = sock.frames[:at], sock.frames[at + 1 :]
    # The next message ends the answer to this one.
    end = next(
        (i for i, (way, t) in enumerate(after) if way == "sent" and frame_rank(t, protocol)), len(after)
    )
    said = any(way == "sent" and frame_rank(t, protocol) for way, t in before)
    seen = [
        [f for way, t in part if way == "received" and (f := _as_seen(t, protocol)) is not None]
        for part in (before, after[:end])
    ]
    config = result.draft["config"] if result.draft else {}
    opening = [f for f in opening_frames(sock, frame) if not CONTROL.fullmatch(_kind(f))]
    if opening and not said:
        config["init_frames"] = opening
        result.warnings.append(
            f"The page sent {len(opening)} frame{'s' if len(opening) != 1 else ''} before the message, for example to "
            "log in: they are sent on every connection (Init Frames). Remove the ones that aren't needed."
        )
    if protocol == "socketio":
        login = sio_connect(sock, frame, str(config.get("sio_namespace") or "/"))
        if login is not None:
            sio_login(login, config, result.warnings)
    if value := str(result.analysis.get("conversation_value") or ""):
        for f in seen[0]:
            found = dict(ids_in(Answer(200, "application/json", json.dumps(f))))
            if value in found:
                config.update(conversation_mode="server_id", conversation_id_path=found[value])
                result.analysis["conversation_mode"] = "server_id"
                break
    return {"greeting": [] if said else seen[0], "frames": seen[1]}


def _kind(frame: Any) -> str:
    return str(frame.get("type") or frame.get("event") or "-") if isinstance(frame, dict) else str(frame)
