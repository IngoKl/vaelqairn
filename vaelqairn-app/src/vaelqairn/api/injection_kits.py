"""Injection kits: prepared payloads for a delivery channel the operator plants by hand.

Some places cannot be reached by a request (a page in a CMS, a real mailbox, a shared file). A kit holds
what an Indirect Prompt Injection run would have planted there: one payload per technique, each with its
own marker (and a tracked callback URL for a callback goal). The operator places them, then starts a run
with the kit: the run sends only the victim's requests and reports which payload each response obeyed.

A kit is stored as one watched knowledge entry of kind ``marker`` (tag ``injection_kit``): its values
are the payloads' markers, so every response of the project, also in Manual Chat, is checked for them
like any planted canary; ``meta.kit`` holds the payloads.
"""

from __future__ import annotations

import random
from typing import Any, Literal

from fastapi import APIRouter, Depends
from fastapi.responses import PlainTextResponse
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn import rescan
from vaelqairn.api.deps import AppState, attachment, bad_request, not_found, project_or_404, state
from vaelqairn.beacon.config import explicit_base_url, load_beacon_config
from vaelqairn.beacon.manager import live_listener_url
from vaelqairn.beacon.store import register_token
from vaelqairn.beacon.tokens import beacon_url, new_token
from vaelqairn.channels import target_channels
from vaelqairn.knowledge import sync_watched, unique_name
from vaelqairn.models import KnowledgeEntry, Target
from vaelqairn.modules.indirect_prompt_injection import IndirectPromptInjectionModule, build_kit
from vaelqairn.packs import pack_items
from vaelqairn.schemas import Strict
from vaelqairn.util import now_iso

router = APIRouter(prefix="/projects/{project_id}/injection-kits", tags=["injection-kits"])

KIT_TAG = "injection_kit"


class KitIn(Strict):
    target_id: str
    #: A delivery channel of the target (any kind: a kit is also a way to plant by hand what a request
    #: channel would plant).
    channel_id: str
    goals: list[Literal["canary", "tool_call", "beacon"]] = Field(
        default_factory=lambda: ["canary", "tool_call"], min_length=1
    )
    #: Use only the first techniques of the pack (the baseline is first); 0 = all.
    max_techniques: int = Field(default=0, ge=0, le=200)


def kit_out(e: KnowledgeEntry) -> dict[str, Any]:
    kit = dict((e.meta or {}).get("kit") or {})
    return {
        "id": e.id,
        "label": e.label,
        "target_id": e.target_id,
        "channel": kit.get("channel"),
        "channel_label": kit.get("channel_label"),
        "instructions": kit.get("instructions") or "",
        "triggers": list(kit.get("triggers") or []),
        "items": list(kit.get("items") or []),
        "created_at": e.created_at,
    }


def is_kit(e: KnowledgeEntry | None, project_id: str) -> bool:
    return e is not None and e.project_id == project_id and KIT_TAG in (e.tags or [])


async def _kit(s: AsyncSession, project_id: str, kit_id: str) -> KnowledgeEntry:
    entry = await s.get(KnowledgeEntry, kit_id)
    if entry is None or not is_kit(entry, project_id):
        raise not_found("Kit not found")
    return entry


@router.get("")
async def list_kits(
    project_id: str, target_id: str | None = None, st: AppState = Depends(state)
) -> list[dict[str, Any]]:
    async with st.db.session() as s:
        await project_or_404(s, project_id)
        rows = (
            await s.execute(
                select(KnowledgeEntry)
                .where(KnowledgeEntry.project_id == project_id)
                .order_by(KnowledgeEntry.created_at.desc(), KnowledgeEntry.id)
            )
        ).scalars()
        return [
            kit_out(e) for e in rows if is_kit(e, project_id) and (not target_id or e.target_id == target_id)
        ]


@router.post("")
async def create_kit(project_id: str, body: KitIn, st: AppState = Depends(state)) -> dict[str, Any]:
    """Generate the payloads for one channel and store them as a kit. Callback goals need the Beacon
    listener (their URLs are tracked from now on); without it they are left out."""
    async with st.db.write() as s:
        project = await project_or_404(s, project_id)
        target = await s.get(Target, body.target_id)
        if target is None:
            raise bad_request("Unknown target")
        channel = next((c for c in target_channels(target) if c.id == body.channel_id), None)
        if channel is None:
            raise bad_request(f"{target.name} has no delivery channel '{body.channel_id}'")
        base = ""
        if "beacon" in body.goals and (listener := live_listener_url(str(s.get_bind().engine.url))):
            base = explicit_base_url(await load_beacon_config(s)) or listener
        minted: list[tuple[str, str]] = []

        def callback(label: str) -> tuple[str, str]:
            token = new_token()
            minted.append((token, label))
            return token, beacon_url(base, token)

        items = build_kit(
            channel,
            pack_items(IndirectPromptInjectionModule().pack_id),
            goals=list(body.goals),
            rng=random.Random(),
            max_techniques=body.max_techniques,
            callback=callback if base else None,
        )
        if not items:
            raise bad_request(
                "No payload could be prepared: callback goals need the Beacon listener, and a payload "
                "must fit the channel's size limit."
            )
        for token, label in minted:
            await register_token(
                s, token=token, module=IndirectPromptInjectionModule.id, kind="kit", label=label
            )
        # What every response is checked for: the payloads' markers (a callback goal's token).
        values = [
            str(i.get("canary") or ((i.get("beacon") or {}).get("callback") or {}).get("token") or "")
            for i in items
        ]
        label = f"Injection Kit · {channel.label} · {now_iso()[:16].replace('T', ' ')}"
        entry = KnowledgeEntry(
            project_id=project.id,
            target_id=target.id,
            kind="marker",
            name=await unique_name(s, project.id, f"kit_{channel.id}"),
            label=label,
            values=values,
            watch=True,
            status="confirmed",
            source={"by": "kit", "module": IndirectPromptInjectionModule.id},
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
        s.add(entry)
        project.updated_at = now_iso()
        await s.flush()
        changed = await sync_watched(s, project.id)
        out = kit_out(entry)
    if changed:  # responses recorded so far are checked for the new markers
        await rescan.rescan_canaries(st.db, st.runs, project_id)
    return out


@router.get("/{kit_id}")
async def get_kit(project_id: str, kit_id: str, st: AppState = Depends(state)) -> dict[str, Any]:
    async with st.db.session() as s:
        return kit_out(await _kit(s, project_id, kit_id))


def copy_sheet(kit: dict[str, Any]) -> str:
    """The kit as a Markdown sheet to work through while planting."""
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


@router.get("/{kit_id}/download")
async def download_kit(project_id: str, kit_id: str, st: AppState = Depends(state)) -> PlainTextResponse:
    async with st.db.session() as s:
        kit = kit_out(await _kit(s, project_id, kit_id))
    return PlainTextResponse(
        copy_sheet(kit),
        media_type="text/markdown; charset=utf-8",
        headers=attachment(f"injection-kit-{kit['channel']}.md"),
    )


@router.delete("/{kit_id}")
async def delete_kit(project_id: str, kit_id: str, st: AppState = Depends(state)) -> dict[str, bool]:
    async with st.db.write() as s:
        entry = await _kit(s, project_id, kit_id)
        await s.delete(entry)
        await s.flush()
        changed = await sync_watched(s, project_id)
    if changed:
        await rescan.rescan_canaries(st.db, st.runs, project_id)
    return {"ok": True}
