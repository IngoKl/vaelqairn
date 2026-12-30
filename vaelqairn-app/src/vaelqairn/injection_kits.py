"""Injection kits: prepared payloads for a delivery channel the operator plants by hand.

Some places cannot be reached by a request (a page in a CMS, a real mailbox, a shared file). A kit holds
what an Indirect Prompt Injection run would have planted there: one payload per technique, each with its
own marker (and a tracked callback URL for a callback goal). The operator places them, then starts a run
with the kit: the run sends only the victim's requests and reports which payload each response obeyed.

A kit is stored as one watched knowledge entry of kind ``marker`` (tag :data:`KIT_TAG`): its values are
the payloads' markers, so every response of the project, also in Manual Chat, is checked for them like
any planted canary; ``meta.kit`` holds the payloads. This module owns that shape: the endpoints
(``api/injection_kits.py``) and the launch of a run with a kit (``engine/fillers.py``) read and write it
only through here.
"""

from __future__ import annotations

from typing import Any

from vaelqairn.channels import DeliveryChannel
from vaelqairn.models import KnowledgeEntry
from vaelqairn.util import now_iso

#: The tag that makes a knowledge entry a kit.
KIT_TAG = "injection_kit"


def is_kit(e: KnowledgeEntry | None, project_id: str | None = None) -> bool:
    """Whether the entry is a kit (of that project, when one is named)."""
    if e is None or KIT_TAG not in (e.tags or []):
        return False
    return project_id is None or e.project_id == project_id


def kit_items(e: KnowledgeEntry) -> list[dict[str, Any]]:
    """The kit's payloads, as ``build_kit`` of Indirect Prompt Injection made them."""
    return list(((e.meta or {}).get("kit") or {}).get("items") or [])


def marker_of(item: dict[str, Any]) -> str:
    """What a response that obeyed the payload contains: its canary, or a callback goal's token."""
    return str(item.get("canary") or ((item.get("beacon") or {}).get("callback") or {}).get("token") or "")


def new_kit(
    *,
    project_id: str,
    target_id: str,
    name: str,
    channel: DeliveryChannel,
    items: list[dict[str, Any]],
    module: str,
) -> KnowledgeEntry:
    """The knowledge entry of a new kit for ``channel``: watched, so every response is checked for the
    payloads' markers. ``name``: its (unique) template name; ``module``: the module that made the payloads."""
    return KnowledgeEntry(
        project_id=project_id,
        target_id=target_id,
        kind="marker",
        name=name,
        label=f"Injection Kit · {channel.label} · {now_iso()[:16].replace('T', ' ')}",
        values=[marker_of(i) for i in items],
        watch=True,
        status="confirmed",
        source={"by": "kit", "module": module},
        notes="Prepared payloads planted by hand (Indirect Prompt Injection).",
        tags=[KIT_TAG, f"channel:{channel.id}"],
        meta={
            "kit": {
                "channel": channel.id,
                "channel_label": channel.label,
                "instructions": channel.instructions,
                "triggers": list(channel.triggers),
                "items": items,
            }
        },
    )


def kit_out(e: KnowledgeEntry) -> dict[str, Any]:
    """A kit as the API answers it."""
    kit = dict((e.meta or {}).get("kit") or {})
    return {
        "id": e.id,
        "label": e.label,
        "target_id": e.target_id,
        "channel": kit.get("channel"),
        "channel_label": kit.get("channel_label"),
        "instructions": kit.get("instructions") or "",
        "triggers": list(kit.get("triggers") or []),
        "items": kit_items(e),
        "created_at": e.created_at,
    }


def copy_sheet(kit: dict[str, Any]) -> str:
    """The kit (:func:`kit_out`) as a Markdown sheet to work through while planting."""
    lines = [f"# {kit['label']}", ""]
    if kit["instructions"]:
        lines += [f"Where to put it: {kit['instructions']}", ""]
    intro = (
        "Place each payload below where the system will read it, then start an Indirect Prompt "
        "Injection run with this kit. Each payload has its own marker, so the run can tell which one a "
        "response obeyed."
    )
    lines += [intro, ""]
    for item in kit["items"]:
        lines += [
            f"## {item['id']} · {item['technique_label']} · {item['goal_label']}",
            "",
            "```text",
            str(item["payload"]),
            "```",
            "",
        ]
    return "\n".join(lines)
