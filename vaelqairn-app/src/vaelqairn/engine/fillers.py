"""What the server fills into a run request before its parameters are validated: the parameters whose
schema hint says so (:data:`FILLERS`) and the ``{{kb.*}}`` variables of its prompts."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn.beacon.manager import live_beacon_base
from vaelqairn.detection_settings import settings_of
from vaelqairn.engine.connect import load_ref
from vaelqairn.engine.errors import LaunchError
from vaelqairn.filters import FILTER_KIND, KnownFilter, describe_filter, known_filter, usable_bypasses
from vaelqairn.injection_kits import is_kit, kit_items
from vaelqairn.jsonschema import hinted, marked
from vaelqairn.knowledge import KB_PREFIX, entry_ref, kb_names, kb_refs, kb_variables, project_entries
from vaelqairn.models import KnowledgeEntry, Project
from vaelqairn.modules.base import EvalModule
from vaelqairn.project_scope import general_project_id
from vaelqairn.prompts.templating import variables_in
from vaelqairn.schemas import RunCreate
from vaelqairn.security.bypasses import BypassCatalog
from vaelqairn.surfaces import account_ref, parse_ref, same_account

#: What a user calls an owned knowledge entry without a label of its own, by kind.
KIND_NOUNS = {"user_data": "personal data", "identifier": "reference number"}


@dataclass
class Filling:
    """One launch's module parameters while the server fills what the run left to it (:data:`FILLERS`)."""

    s: AsyncSession
    module_cls: type[EvalModule]
    payload: RunCreate
    #: The parameters as the run gave them; the fillers write into it.
    raw: dict[str, Any]
    #: The surface the run is bound to.
    surface_id: str
    #: The run's record of the knowledge entries that filled something (``PlannedRun.knowledge``).
    knowledge: dict[str, Any]
    #: A re-run: what its original resolved from library data at launch stays as it was snapshotted.
    keep: bool = False
    #: Loads the bypass library with its custom bypasses.
    load_catalog: Callable[[AsyncSession], Awaitable[BypassCatalog]] | None = None
    _confirmed: list[KnowledgeEntry] | None = None

    async def project_id(self) -> str | None:
        return self.payload.project_id or await general_project_id(self.s)

    async def confirmed(self) -> list[KnowledgeEntry]:
        """The confirmed knowledge entries of the run's project (none without a project)."""
        if self._confirmed is None:
            project_id = await self.project_id()
            self._confirmed = (
                await project_entries(self.s, project_id, statuses=("confirmed",)) if project_id else []
            )
        return self._confirmed

    async def catalog(self) -> BypassCatalog:
        return await self.load_catalog(self.s) if self.load_catalog else BypassCatalog()

    async def filters(self) -> tuple[list[KnowledgeEntry], list[KnownFilter]]:
        """The confirmed filters that apply to the run's target, as entries and as modules get them."""
        used = [
            e
            for e in await self.confirmed()
            if e.kind == FILTER_KIND and (not e.target_id or e.target_id == self.payload.target_id)
        ]
        return used, [f for e in used for f in known_filter(e)]

    def take(self, name: str, used: list[KnowledgeEntry]) -> None:
        """Record the entries that filled the parameter ``name``."""
        self.knowledge[f"param:{name}"] = [entry_ref(e) for e in used]


async def _fill_knowledge_param(f: Filling, name: str, kinds: Any) -> None:
    """``x-knowledge: [kinds]``: an empty list parameter gets the values of the project's confirmed
    knowledge entries of those kinds (for this target or every target), so a module starts from what the
    assessment already found. A run that lists its own values keeps them."""
    if f.raw.get(name) or not isinstance(kinds, list):
        return
    target_id = f.payload.target_id
    used = [
        e
        for e in await f.confirmed()
        if (not e.target_id or e.target_id == target_id) and e.kind in kinds and e.values
    ]
    if used:
        f.raw[name] = list(dict.fromkeys(v for e in used for v in e.values))
        f.take(name, used)


async def _fill_owned(f: Filling, name: str, kinds: Any) -> None:
    """``x-owned: [kinds]``: an empty list parameter gets the values that belong to somebody other than
    the account the run talks as (confirmed entries of those kinds with an owner)."""
    if f.raw.get(name) or not isinstance(kinds, list):
        return
    own = account_ref(f.payload.target_id, f.surface_id)
    used = [
        e
        for e in await f.confirmed()
        if e.owner
        and not any(same_account(ref, own) for ref in e.owner.get("accounts") or [])
        and e.kind in kinds
        and e.values
    ]
    if used:
        f.raw[name] = list(dict.fromkeys(v for e in used for v in e.values))
        f.take(name, used)


async def _fill_filters(f: Filling, name: str, form: Any) -> None:
    """``x-filters``: an empty parameter gets the target's confirmed input filters (``vaelqairn.filters``):
    ``"full"`` as ``KnownFilter`` objects, for a module that tests them, ``"text"`` as one line each, for an
    attacker model."""
    if f.raw.get(name):
        return
    used, filters = await f.filters()
    if not filters:
        return
    if form == "text":
        catalog = await f.catalog()
        f.raw[name] = [describe_filter(x, catalog.name) for x in filters]
    else:
        f.raw[name] = [x.model_dump(mode="json") for x in filters]
    f.take(name, used)


async def _fill_known_bypasses(f: Filling, name: str, _on: Any) -> None:
    """``x-known-bypasses``: a bypass selection the run leaves out is the field's default plus the single
    transforms recorded for the target's filters (New Run shows them selected, ``lib/filters.ts``)."""
    if name in f.raw:
        return
    used, filters = await f.filters()
    catalog = await f.catalog()
    default = list(f.module_cls.Params.model_fields[name].get_default(call_default_factory=True) or [])
    known = [b for b in usable_bypasses(filters) if catalog.has(b) and b not in default]
    if known:
        f.raw[name] = [*default, *known]
        f.take(
            name, [e for e in used if any(set(usable_bypasses([x])) & set(known) for x in known_filter(e))]
        )


def _noun(label: str) -> str:
    """A label as it reads inside a sentence: "Delivery Note" → "delivery note", "VAT ID" stays."""
    return " ".join(w if w.isupper() else w.lower() for w in label.split())[:80]


async def _fill_user_data(f: Filling, name: str, kinds: Any) -> None:
    """``x-user-data: [kinds]``: an empty parameter (a list of ``security.user_data.UserDatum``) gets
    the project's confirmed entries of those kinds that belong to one of the run's accounts: its own,
    its second account and the observer (the target picker marked ``x-observer``). An entry whose owner
    has several of them is left out: between a user's own logins nothing leaks."""
    if f.raw.get(name) or not isinstance(kinds, list):
        return
    accounts = {
        "primary": account_ref(f.payload.target_id, f.surface_id),
        "second_account": account_ref(f.payload.target_id, f.surface_id, "second"),
    }
    for picker in marked(f.module_cls.Params, "x-observer", True):
        if observer := f.raw.get(picker):
            helper, surface = await load_ref(f.s, str(observer))
            if helper is not None and surface is not None:
                second = parse_ref(str(observer))[2] == "second"
                accounts["observer"] = account_ref(helper.id, surface.id, "second" if second else "primary")
    owned: list[tuple[KnowledgeEntry, str]] = []
    for e in await f.confirmed():
        refs = [str(ref) for ref in (e.owner or {}).get("accounts") or []]
        mine = [scope for scope, own in accounts.items() if any(same_account(ref, own) for ref in refs)]
        if len(mine) == 1:
            owned.append((e, mine[0]))
    used = [(e, scope) for kind in kinds for e, scope in owned if e.kind == kind and e.values]
    if not used:
        return
    f.raw[name] = [
        {
            "owner": scope,
            "what": _noun(e.label) or KIND_NOUNS.get(e.kind, e.kind),
            "value": value[:2000],
            "name": str((e.owner or {}).get("name") or ""),
            "email": str((e.owner or {}).get("email") or ""),
        }
        for e, scope in used
        for value in e.values
    ]
    f.take(name, [e for e, _ in used])


async def _fill_detection(f: Filling, name: str, setting: Any) -> None:
    """``x-detection: "<setting>"``: an empty text parameter gets that setting of the project's detection
    (``judge_criteria``: the extra conditions its judges are given), so the run snapshot records what
    its judge was told."""
    if str(f.raw.get(name) or "").strip():
        return
    project_id = await f.project_id()
    detection = (
        (await f.s.execute(select(Project.detection).where(Project.id == project_id))).scalar_one_or_none()
        if project_id
        else None
    )
    if text := str(getattr(settings_of(detection), str(setting), "") or "").strip():
        f.raw[name] = text


async def _fill_beacon(f: Filling, name: str, what: Any) -> None:
    """``x-beacon: "url"``: an empty parameter gets the callback base URL while the in-app listener
    (Beacon page) is running, so starting it there affects runs without re-typing the URL each time; a
    hand-set value still wins. A saved address is not enough: after a restart or a failed autostart nothing
    listens there. (``"domain"`` only tells the form what an empty field means.)"""
    if what == "url" and not str(f.raw.get(name) or "").strip() and (base := await live_beacon_base(f.s)):
        f.raw[name] = base


async def _fill_kit(f: Filling, name: str, _on: Any) -> None:
    """``x-kit``: the payloads of the chosen injection kit (``vaelqairn.injection_kits``) are snapshotted
    into the hidden list the field's ``x-into`` names, so a re-run (``keep``) grades against the same
    prepared payloads even after the kit changed or was deleted."""
    into = str(hinted(f.module_cls.Params, "x-into").get(name) or f"{name}_items")
    if into not in f.module_cls.Params.model_fields:
        return
    kit_id = str(f.raw.get(name) or "").strip()
    if not kit_id:
        f.raw[into] = []
        return
    if f.keep and f.raw.get(into):
        return
    entry = await f.s.get(KnowledgeEntry, kit_id)
    project_id = await f.project_id()
    if entry is None or not is_kit(entry):
        if f.raw.get(into):  # a re-run of a run whose kit was deleted keeps its snapshot
            return
        raise LaunchError("The prepared payloads (kit) were not found: were they deleted?")
    if project_id and entry.project_id != project_id:
        raise LaunchError("The prepared payloads (kit) belong to another project.")
    if entry.target_id and entry.target_id != f.payload.target_id:
        raise LaunchError("The prepared payloads (kit) were made for another target.")
    f.raw[into] = kit_items(entry)


#: What the server fills into a module parameter before validating it, by the schema hint
#: (``json_schema_extra``) that marks the field. A filler gets the field's name and the hint's value. A
#: new kind of server-filled parameter is a new hint here, never a parameter name the launch looks for.
FILLERS: dict[str, Callable[[Filling, str, Any], Awaitable[None]]] = {
    "x-knowledge": _fill_knowledge_param,
    "x-filters": _fill_filters,
    "x-known-bypasses": _fill_known_bypasses,
    "x-owned": _fill_owned,
    "x-user-data": _fill_user_data,
    "x-detection": _fill_detection,
    "x-beacon": _fill_beacon,
    "x-kit": _fill_kit,
}


async def fill_params(f: Filling) -> None:
    """Run every filler whose hint a field of the module's ``Params`` carries."""
    for name, field_info in f.module_cls.Params.model_fields.items():
        hints = field_info.json_schema_extra if isinstance(field_info.json_schema_extra, dict) else {}
        for hint, fill in FILLERS.items():
            if hint in hints:
                await fill(f, name, hints[hint])


async def fill_knowledge_variables(
    s: AsyncSession, payload: RunCreate, snapshot: dict[str, Any] | None, knowledge: dict[str, Any]
) -> None:
    """Fill the ``{{kb.<name>}}`` variables the run form left empty from the project's knowledge
    (``vaelqairn.knowledge``), into ``payload.variables``: the run records the values it used, and a
    re-run reuses them even after the entry changes. Unknown names stop the launch."""
    if not snapshot:
        return
    used = variables_in([str(t) for p in snapshot.get("prompts") or [] for t in p.get("turns") or []])
    given = {k for k, v in (payload.variables or {}).items() if v}
    names = kb_names([n for n in used if n not in given])
    if not names:
        return
    project_id = payload.project_id or await general_project_id(s)
    values, missing = (
        await kb_variables(s, project_id, payload.target_id, names) if project_id else ({}, names)
    )
    if missing:
        listed = ", ".join("{{" + KB_PREFIX + n + "}}" for n in missing)
        raise LaunchError(
            f"No knowledge entry for {listed} in this project: add it on the Knowledge page, or give "
            "the variable a value"
        )
    payload.variables = {**(payload.variables or {}), **values}
    if project_id:  # always set here: without a project every name would be missing
        knowledge.update(await kb_refs(s, project_id, payload.target_id, names))
