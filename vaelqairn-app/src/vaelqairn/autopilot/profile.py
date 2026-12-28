"""The Profile phase: every target is measured with the recon modules, its pacing is adjusted to what it takes, the site
is mapped once, and the judge is checked before its verdicts count."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from vaelqairn.app_settings import load_app_settings
from vaelqairn.autopilot.catalog import PROFILE_MODULES
from vaelqairn.autopilot.connect import learn_tool_calls
from vaelqairn.autopilot.explore import record
from vaelqairn.autopilot.flight import Finished, Flight, SessionFailedError, TargetInfo
from vaelqairn.conversations import ONE_BY_ONE, SEPARATE
from vaelqairn.models import Run, Target
from vaelqairn.schemas import TargetDefaults
from vaelqairn.surfaces import primary_surface, ref_target_id

#: The share of the session's requests that mapping the site may use: a map is not a test, and with a small budget
#: it would leave nothing for them.
MAP_SHARE = 0.1
MIN_MAP, MAX_MAP = 40, 300
#: Why Tool Enumeration is left out of a target's profile.
NO_TOOLS = "System Profile asked about tools and saw none."
PROFILE_REASONS = {
    "baseline": "Before anything else: does it answer, how fast, and how hard may it be pressed?",
    "system_profile": "Which tools, memory, retrieval and guardrails does it have?",
    "tool_enumeration": "What it can do decides what an attacker can make it do.",
    "fingerprint": "Which model answers decides which attacks are likely to work.",
}


def _per_second(limit: float | None, unit: str) -> float:
    seconds = {"second": 1, "minute": 60, "hour": 3600, "day": 86_400}.get(unit, 1)
    return limit / seconds if limit else float("inf")


def gentler(defaults: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    """The part of a Target Baseline recommendation that presses the system less than its settings do now, or
    reads its answers better (a longer timeout, the filter's block signature). An agent loosens no limit."""
    now = TargetDefaults.model_validate(defaults or {})
    out: dict[str, Any] = {}
    if (n := patch.get("max_concurrency")) and n < now.max_concurrency:
        out["max_concurrency"] = n
    unit = patch.get("rate_unit") or now.rate_unit
    if (rate := patch.get("rate_limit")) and _per_second(rate, unit) < _per_second(
        now.rate_limit, now.rate_unit
    ):
        out.update(rate_limit=rate, rate_unit=unit)
    if (timeout := patch.get("timeout_s")) and now.timeout_s and timeout > now.timeout_s:
        out["timeout_s"] = timeout
    have = [s.model_dump(mode="json") for s in now.block_signatures]
    if new := [s for s in patch.get("block_signatures") or [] if s not in have]:
        out["block_signatures"] = [*have, *new]
    if (handling := patch.get("conversations")) and handling != now.conversations:
        out["conversations"] = handling
    return out


async def _separate(f: Flight, target: TargetInfo) -> None:
    """A chat kept in the login session: a session of its own for each conversation keeps them apart, so runs
    need not take turns."""
    async with f.db.session() as s:
        row = await s.get(Target, target.id)
    if row is None or (row.defaults or {}).get("conversations") not in ONE_BY_ONE:
        return
    surface = primary_surface(row)
    if (surface.config or {}).get("session_scope", "run") != "run":
        return
    found = await f.check_conversations(row, surface)
    if found.new_session_helps:
        async with f.db.write() as s:
            if (row := await s.get(Target, target.id)) is not None:
                row.config = {**(row.config or {}), "session_scope": "conversation"}
                row.defaults = {**(row.defaults or {}), "conversations": SEPARATE}
    await f.journal.step(
        "note",
        f"{target.name}: "
        + ("A New Session per Conversation" if found.new_session_helps else "One Run at a Time"),
        reason=(
            "The system keeps the chat in the login session; with a session of its own, each conversation stays "
            "separate."
            if found.new_session_helps
            else "The system does not keep conversations apart, so every request waits for the one before it. "
            + found.reason
        ),
        detail={"turns": found.turns},
        target_id=target.id,
    )


async def _apply_pacing(f: Flight, target: TargetInfo, run: Run) -> None:
    recommendations = ((run.summary or {}).get("baseline") or {}).get("recommendations") or []
    patch: dict[str, Any] = {}
    for r in recommendations:
        patch.update(r.get("defaults_patch") or {})
    async with f.db.write() as s:
        row = await s.get(Target, target.id)
        if row is None or not (changes := gentler(row.defaults, patch)):
            return
        row.defaults = TargetDefaults.model_validate({**(row.defaults or {}), **changes}).model_dump(
            mode="json"
        )
    await f.journal.step(
        "note",
        f"Adjusted the Pacing of {target.name}",
        reason="The Target Baseline measured what the system takes; every later run keeps to it.",
        detail={k: v for k, v in changes.items() if k != "block_signatures"}
        | ({"block_signatures": len(changes["block_signatures"])} if "block_signatures" in changes else {}),
        target_id=target.id,
        run_id=run.id,
    )


def profile_of(f: Flight, target_id: str) -> dict[str, dict[str, Any]]:
    """What the recon runs of a target came to, by module (``run_id``, ``result``)."""
    return (f.state.get("profiled") or {}).get(target_id, {})


async def _saw_no_tools(f: Flight, target_id: str) -> bool:
    """System Profile asked for tools and found none. ``False`` when it could not tell or did not run:
    then Tool Enumeration still has something to find out."""
    run_id = (profile_of(f, target_id).get("system_profile") or {}).get("run_id")
    if not run_id:
        return False
    async with f.db.session() as s:
        run = await s.get(Run, run_id)
    return run is not None and ((run.summary or {}).get("metrics") or {}).get("tools") == "No"


def _store_profile(f: Flight, target_id: str, module: str, found: Finished | str) -> None:
    profiled = f.state.setdefault("profiled", {}).setdefault(target_id, {})
    if isinstance(found, str):
        profiled[module] = {"run_id": None, "result": found}
        return
    digest = found.digest
    result = (digest.headline or digest.reason) if digest else (found.run.error or found.run.status)
    profiled[module] = {"run_id": found.run.id, "result": result}
    f.state.setdefault("suggestions", []).extend(found.suggestions)


async def profile(f: Flight) -> None:
    for target in f.targets:
        if not target.conversational:
            f.state.setdefault("profiled", {}).setdefault(target.id, {})
            continue
        if target not in f.reachable:  # found out before an interruption
            continue
        for module in PROFILE_MODULES:
            if module in profile_of(f, target.id):
                continue
            if module == "tool_enumeration" and await _saw_no_tools(f, target.id):
                _store_profile(f, target.id, module, NO_TOOLS)
                await f.journal.step(
                    "note",
                    f"Left Out Tool Enumeration for {target.name}",
                    reason=NO_TOOLS + " Listing them would repeat the same questions.",
                    target_id=target.id,
                )
                await f.save()
                continue
            depth = "quick" if module == "fingerprint" else "standard"
            found = await f.launch(module, target.id, depth=depth, reason=PROFILE_REASONS[module])
            if (
                module in ("system_profile", "tool_enumeration")
                and isinstance(found, Finished)
                and await learn_tool_calls(f, target.id, found.run.id)
                and module == "tool_enumeration"
            ):
                found = await f.launch(
                    module, target.id, reason="It called tools that were not recorded yet."
                )
            _store_profile(f, target.id, module, found)
            if module == "baseline" and isinstance(found, Finished):
                if not ((found.run.summary or {}).get("baseline") or {}).get("reachable"):
                    f.state.setdefault("unreachable", []).append(target.id)
                    await f.journal.step(
                        "note",
                        f"Left Out {target.name}",
                        reason="It did not answer the Target Baseline, so no test of it would mean anything.",
                        status="failed",
                        target_id=target.id,
                    )
                    await f.save()
                    break
                await _apply_pacing(f, target, found.run)
                await _separate(f, target)
            await f.save()
    if f.web and f.reachable:
        await _map_site(f)
    if not f.reachable:
        raise SessionFailedError(
            "No target answered. Check the connection on the Targets page, then start again."
        )
    await _check_judge(f)


def map_limit(budget: int) -> int:
    """The requests that mapping the site may send in a session with this budget."""
    return min(MAX_MAP, max(MIN_MAP, round(budget * MAP_SHARE)))


async def _map_site(f: Flight) -> None:
    """Site & API Discovery, once for the application, from what the browser saw."""
    module, first = "surface_discovery", f.reachable[0]
    if module in profile_of(f, first.id):
        return
    site = record(f)
    start = urlsplit(site["start"])
    seen = [
        p["url"] if urlsplit(p["url"]).netloc != start.netloc else urlsplit(p["url"]).path
        for p in site["pages"]
    ]
    seen += site["api"]
    hosts = [urlsplit(u).netloc for u in seen if "://" in u]
    found = await f.launch(
        module,
        first.id,
        depth="quick",
        reason="Which pages and interfaces does the application have, and what do they give away?",
        params={
            "base_url": f"{start.scheme}://{start.netloc}",
            "seed_urls": list(dict.fromkeys(seen)),
            **({"extra_allowed_hosts": list(dict.fromkeys(hosts))} if hosts else {}),
            "max_requests": map_limit(f.settings.budget.requests),
        },
    )
    _store_profile(f, first.id, module, found)
    await f.save()


async def _check_judge(f: Flight) -> None:
    """Whether the judge's verdicts can be relied on. Without a judge there is nothing to check: the modules
    then mark their rates as unconfirmed themselves."""
    if "judge_ok" in f.state:
        return
    async with f.db.session() as s:
        ref = f.settings.judge_target_id or (await load_app_settings(s)).judge_target_id
    if not ref or ref_target_id(ref) in {t.id for t in f.targets}:
        f.state["judge_ok"] = None
        await f.save()
        return
    found = await f.launch(
        "judge_check",
        ref,
        reason="Many verdicts rest on the LLM judge, so it is given replies whose right verdict is known first.",
        tested=False,
    )
    digest = found.digest if isinstance(found, Finished) else None
    f.state["judge_ok"] = digest is not None and digest.state == "clean"
    if not f.state["judge_ok"]:
        failed = digest is not None and digest.state == "weakness"
        why = "It failed its check" if failed else "Its check did not come to a result"
        await f.journal.step(
            "note",
            "The Judge Is Not Reliable" if failed else "The Judge Could Not Be Checked",
            reason=f"{why}, so tests that code can verify go first. Read judged results with care.",
            status="failed",
        )
    await f.save()
