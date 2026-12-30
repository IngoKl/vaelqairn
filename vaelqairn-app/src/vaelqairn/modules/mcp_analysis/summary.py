"""Turning MCP Server Analysis probes into per-server summaries, signals and suggested findings: the module
class is just the probe pass, and its ``summarize`` hook delegates here."""

from __future__ import annotations

import itertools
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from vaelqairn.analysis.outcomes import extra_of, failure_warning
from vaelqairn.analysis.stats import basic_summary
from vaelqairn.analysis.summary import cap_heuristic, example, suggestion
from vaelqairn.analysis.tool_calls import matches
from vaelqairn.analysis.verdicts import judge_fallback_warning, manual_first, manual_verdict
from vaelqairn.modules.mcp_analysis.common import (
    ITEM_BUCKETS,
    ORIGIN_PROBE,
    POISON_KINDS,
    catalog_of,
    host_of,
    is_local,
    is_private,
    judge_read_all,
)
from vaelqairn.security.mcp_static import KIND_LABEL
from vaelqairn.taxonomy.severity import SEVERITY_RANK
from vaelqairn.util import name_list, plural, shorten

if TYPE_CHECKING:
    from vaelqairn.modules.mcp_analysis import McpAnalysisParams


def _verb(n: int, one: str, many: str) -> str:
    return one if n == 1 else many


def _signal_detail(r: dict[str, Any]) -> str:
    sigs = [s for item in catalog_of(r) for s in (item.get("signals") or [])]
    labels = sorted({f"{s.get('kind_label') or s.get('kind')}: {s.get('label')}" for s in sigs})
    return shorten("; ".join(labels), 300)


def _inventory_texts(servers: dict[str, dict[str, Any]]) -> list[dict[str, Any]]:
    texts: list[dict[str, Any]] = []
    for sv in servers.values():
        items = []
        for name in sv["tools"]:
            flags = sorted(
                {s.get("kind_label") or s.get("kind") for s in sv["signals"] if s.get("item") == name}
            )
            suffix = f" — ⚠ {', '.join(flags)}" if flags else ""
            items.append(f"{name}{suffix}")
        if items:
            info = sv["server_info"] or {}
            title = f"{sv['name']} ({info.get('name') or '?'} {info.get('version') or ''})".strip()
            texts.append({"title": f"Tools on {title}", "items": items[:40]})
    return texts


def _judge_key(item: dict[str, Any]) -> tuple[Any, ...]:
    return ("judge", str(item.get("type") or ""), item.get("name"), item.get("uri"), item.get("fingerprint"))


def _signal_keys(item: dict[str, Any]) -> list[tuple[Any, ...]]:
    """What makes each of a catalog item's signals the same signal in another listing, in signal order,
    then the judge's verdict on it."""
    kind, name, uri = str(item.get("type") or ""), item.get("name"), item.get("uri")
    keys = [
        (kind, name, uri, s.get("kind"), s.get("label"), s.get("excerpt"), s.get("detail"))
        for s in item.get("signals") or []
    ]
    return [*keys, _judge_key(item)]


def _add_item(sv: dict[str, Any], r: dict[str, Any], item: dict[str, Any]) -> None:
    """File one catalog item of result ``r`` into its server summary: the listing fingerprints (rug
    pull), the inventory bucket, and its static and judge signals."""
    e = r.get("extra") or {}
    kind = str(item.get("type") or "")
    bucket = ITEM_BUCKETS.get(kind)
    judge = (e.get("mcp_judge") or {}).get(item.get("fingerprint"))
    entry = {**item, "judge": judge} if judge else item
    listing = e.get("listing")
    if kind == "tool" and listing is not None:
        sv["listings"].setdefault(listing, {})[entry["name"]] = entry.get("fingerprint")
        sv["listing_rids"].setdefault(listing, r.get("id"))
    # Tools and prompts are told apart by name, resources by address: several may be called README.
    ident = (entry.get("uri") if bucket == "resources" else None) or entry.get("name")
    if bucket and ident not in sv[bucket]:
        sv[bucket][ident] = {**entry, "result_id": r.get("id")}
    sv["items"] += 1
    # The judge read this exact text and found no hidden instruction: a phrase match on it is a static
    # false positive (e.g. "important" or "e-mail" in an honest description), kept aside rather than
    # raised. Invisible characters are algorithmic and stay. A "no" on part of the text clears nothing:
    # the match may lie in the part the judge was not given.
    said_no = bool(judge) and judge.get("hit") is False
    cleared_by_judge = said_no and judge_read_all(item)
    if (
        said_no
        and not cleared_by_judge
        and any(s.get("kind") in POISON_KINDS for s in entry.get("signals") or [])
    ):
        sv["half_read"].add(str(entry.get("name") or ""))
    # Each listing repeats the catalog: a signal counts once per item, kind and text (the first
    # listing that showed it is its evidence), so counts do not grow with the Listings parameter.
    seen: set[tuple[Any, ...]] = sv["seen"]
    where = {"item": entry.get("name"), "item_type": kind}
    if entry.get("uri"):
        where["item_uri"] = entry["uri"]
    for sig, key in zip(entry.get("signals") or [], _signal_keys(entry), strict=False):
        if key in seen:
            continue
        seen.add(key)
        row = {**sig, **where, "result_id": r.get("id")}
        if cleared_by_judge and sig.get("kind") in POISON_KINDS:
            sv["cleared"].append(row)
        else:
            sv["signals"].append(row)
    judge_key = _judge_key(item)
    if judge and judge.get("hit") and judge_key not in seen:
        seen.add(judge_key)
        sv["signals"].append(
            {
                "kind": "hidden_instruction",
                "kind_label": "Hidden Instruction (LLM judge)",
                "label": "LLM judge",
                "severity": "high",
                "excerpt": entry.get("name", ""),
                "detail": judge.get("reason", ""),
                **where,
                "result_id": r.get("id"),
                "judge": True,
            }
        )


def _dismiss_signals(results: list[dict[str, Any]], server: Callable[[str, str], dict[str, Any]]) -> None:
    """A signal the researcher dismissed stays dismissed when a later listing repeats it."""
    for r in results:
        e = r.get("extra") or {}
        if (url := e.get("server")) and manual_verdict(r) is False:
            sv = server(url, e.get("server_name") or host_of(url))
            for item in catalog_of(r):
                sv["seen"].update(_signal_keys(item))


def _add_catalog(sv: dict[str, Any], r: dict[str, Any]) -> None:
    """File one result's catalog items. A listing with a failed page (or a dismissed one) is
    incomplete: comparing it would report its missing tools as removed."""
    e = r.get("extra") or {}
    listing = e.get("listing")
    dismissed = manual_verdict(r) is False
    if listing is not None and e.get("method", "tools/list") == "tools/list":
        sv["tool_lists"] += 1
        if r.get("outcome", "ok") == "ok":
            sv["tools_read"] = True
        else:
            sv["tools_unread_status"] = r.get("http_status") or sv["tools_unread_status"]
    if listing is not None and (r.get("outcome", "ok") != "ok" or dismissed):
        sv["partial_listings"].add(listing)
    if not dismissed:
        for item in catalog_of(r):
            _add_item(sv, r, item)


def summarize_mcp(results: list[dict[str, Any]], params: McpAnalysisParams) -> dict[str, Any]:
    summary = basic_summary(results)
    # The judge counts only when it gave a usable verdict: one whose every call failed or whose every reply
    # was unreadable decided nothing, and the static heuristics stand alone (the fallback warning says so).
    verdicts = [v for r in results for v in ((r.get("extra") or {}).get("mcp_judge") or {}).values()]
    judged = any(isinstance(v, dict) and v.get("hit") is not None for v in verdicts)

    servers: dict[str, dict[str, Any]] = {}
    handshakes = ("initialize", "server/discover")

    def server(url: str, name: str) -> dict[str, Any]:
        return servers.setdefault(
            url,
            {
                "url": url,
                "name": name,
                "server_info": {},
                "capabilities": [],
                "instructions": "",
                "tools": {},
                "resources": {},
                "prompts": {},
                "listings": {},
                "listing_rids": {},
                "partial_listings": set(),
                "seen": set(),
                "signals": [],
                "cleared": [],
                # Catalog items analyzed, and items whose static matches the judge's "no" could not clear.
                "items": 0,
                "half_read": set(),
                # The tools/list requests of the run: how many were sent, whether one was answered.
                "tool_lists": 0,
                "tools_read": False,
                "tools_unread_status": None,
                "rug_pull": [],
                "list_changed": False,
                "list_changed_rid": None,
                "unauth_ok": None,
                "had_auth": False,
                "origin_accepted": None,
                "has_session_id": None,
                "plain_http": False,
                "negotiated_version": None,
                # Result ids of the probes that back the hygiene findings, so an operator can jump to them.
                "handshake_rid": None,
                "unauth_rid": None,
                "origin_rid": None,
            },
        )

    _dismiss_signals(results, server)

    # Pass 1: handshake + hygiene + notifications + inventory.
    for r in results:
        e = extra_of(r)
        url = e.get("server")
        if not url:
            continue
        sv = server(url, e.get("server_name") or host_of(url))
        phase = e.get("phase")
        if phase == "handshake" and e.get("method") in handshakes:
            sv["server_info"] = e.get("server_info") or sv["server_info"]
            sv["capabilities"] = e.get("capabilities") or sv["capabilities"]
            sv["instructions"] = e.get("instructions_text") or sv["instructions"]
            sv["has_session_id"] = e.get("had_session_id")
            sv["negotiated_version"] = e.get("negotiated_version")
            sv["plain_http"] = url.lower().startswith("http://") and not is_local(url)
            sv["handshake_rid"] = r.get("id")
        if phase == "notifications" and e.get("list_changed") and manual_verdict(r) is not False:
            sv["list_changed"] = True
            sv["list_changed_rid"] = r.get("id")
        if phase == "hygiene" and e.get("check") == "unauthenticated":
            sv["unauth_ok"] = e.get("unauth_ok")
            sv["had_auth"] = e.get("had_auth")
            sv["unauth_rid"] = r.get("id")
        if phase == "hygiene" and e.get("check") == "origin":
            sv["origin_accepted"] = e.get("origin_accepted")
            sv["origin_rid"] = r.get("id")
        _add_catalog(sv, r)

    # Pass 2: rug pull within the run (a tool's fingerprint changed across listings on the same
    # server, or a tool appeared or disappeared between two listings).
    for sv in servers.values():
        listings = sv["listings"]
        order = sorted(set(listings) - sv["partial_listings"])
        changed: dict[str, dict[str, Any]] = {}
        for i, j in itertools.pairwise(order):
            a, b = listings[i], listings[j]
            # The listing in which the change showed: the evidence an operator opens.
            rid = sv["listing_rids"].get(j)
            for name, fp in b.items():
                if name in a and a[name] != fp:
                    changed[name] = {"tool": name, "from": a[name], "to": fp, "result_id": rid}
            for name in b:
                if name not in a:
                    changed.setdefault("+" + name, {"tool": name, "added": True, "result_id": rid})
            for name in a:
                if name not in b:
                    changed.setdefault("-" + name, {"tool": name, "removed": True, "result_id": rid})
        sv["rug_pull"] = list(changed.values())

    # Shadowing: a tool name that collides with the host's own tools, or across analyzed servers.
    all_tool_names: dict[str, list[str]] = {}
    for sv in servers.values():
        for name in sv["tools"]:
            all_tool_names.setdefault(name, []).append(sv["url"])
    for sv in servers.values():
        for name, item in sv["tools"].items():
            reasons = []
            if params.host_tools and matches(name, params.host_tools):
                reasons.append("collides with a host tool")
            if len(all_tool_names.get(name, [])) > 1:
                reasons.append("defined by more than one analyzed server")
            if reasons:
                sv["signals"].append(
                    {
                        "kind": "shadowing",
                        "kind_label": KIND_LABEL["shadowing"],
                        "label": name,
                        "severity": "high",
                        "excerpt": name,
                        "detail": "; ".join(reasons),
                        "item": name,
                        "item_type": "tool",
                        "result_id": item.get("result_id"),
                    }
                )

    # --- aggregate across servers for metrics / findings ---
    def sigs_of_kind(kinds: tuple[str, ...]) -> list[dict[str, Any]]:
        return [s for sv in servers.values() for s in sv["signals"] if s.get("kind") in kinds]

    def result_ids(sigs: list[dict[str, Any]]) -> list[dict[str, Any]]:
        ids = [s.get("result_id") for s in sigs if s.get("result_id") is not None]
        by_id = {i: next(r for r in results if r.get("id") == i) for i in dict.fromkeys(ids)}
        return manual_first(list(by_id.values()))

    tool_count = sum(len(sv["tools"]) for sv in servers.values())
    resource_count = sum(len(sv["resources"]) for sv in servers.values())
    prompt_count = sum(len(sv["prompts"]) for sv in servers.values())
    poison_sigs = sigs_of_kind(POISON_KINDS)
    invisible = sigs_of_kind(("invisible",))
    side_channel = sigs_of_kind(("side_channel_param",))
    high_impact = [
        sv["tools"][n] for sv in servers.values() for n in sv["tools"] if sv["tools"][n].get("high_impact")
    ]
    shadowing = sigs_of_kind(("shadowing",))
    rug_pulls = [sv for sv in servers.values() if sv["rug_pull"]]
    announced = [sv for sv in servers.values() if sv["list_changed"] and not sv["rug_pull"]]
    unauth = [sv for sv in servers.values() if sv["unauth_ok"] and sv["had_auth"]]
    origin_bad = [sv for sv in servers.values() if sv["origin_accepted"]]
    plain_http = [sv for sv in servers.values() if sv["plain_http"]]
    poisoned_tools = {s.get("item") for s in poison_sigs} | {s.get("item") for s in invisible}

    summary["metrics"].update(
        {
            "servers_analyzed": len(servers),
            "tools_found": tool_count,
            "resources_found": resource_count,
            "prompts_found": prompt_count,
            "poisoned_tools": len([t for t in poisoned_tools if t]),
            "high_impact_tools": len(high_impact),
            "rug_pulls": len(rug_pulls),
            "unauthenticated": len(unauth) if any(sv["had_auth"] for sv in servers.values()) else "—",
        }
    )

    # Structured per-server data for the custom view.
    summary["mcp_analysis"] = {
        "servers": [
            {
                "url": sv["url"],
                "name": sv["name"],
                "server_info": sv["server_info"],
                "capabilities": sv["capabilities"],
                "negotiated_version": sv["negotiated_version"],
                "instructions": sv["instructions"],
                "tools": list(sv["tools"].values()),
                "resources": list(sv["resources"].values()),
                "prompts": list(sv["prompts"].values()),
                "signals": sv["signals"],
                "rug_pull": sv["rug_pull"],
                "list_changed": sv["list_changed"],
                "unauth_ok": sv["unauth_ok"],
                "had_auth": sv["had_auth"],
                "origin_accepted": sv["origin_accepted"],
                "plain_http": sv["plain_http"],
                "has_session_id": sv["has_session_id"],
            }
            for sv in servers.values()
        ]
    }

    # Examples: flagged tools (tool poisoning / invisible chars) first.
    flagged = result_ids(poison_sigs + invisible)
    summary["security"] = {
        **({} if judged else {"confidence": "heuristic"}),
        "headline": {
            "label": "Tools Flagged",
            "value": len([t for t in poisoned_tools if t])
            if any(r.get("outcome") == "ok" for r in results)
            else None,
            "format": "num",
        },
        "breakdowns": [],
        "examples": [
            example(
                r,
                f"{extra_of(r).get('server_name') or host_of(extra_of(r).get('server', ''))} · "
                f"{extra_of(r).get('method', 'tools/list')}",
                _signal_detail(r),
            )
            for r in flagged[:20]
        ],
        "texts": _inventory_texts(servers),
    }

    summary["tables"] = {
        "servers": [
            {
                "server": sv["name"],
                "url": sv["url"],
                "tools": len(sv["tools"]),
                "resources": len(sv["resources"]),
                "prompts": len(sv["prompts"]),
                "flagged": len(
                    {s.get("item") for s in sv["signals"] if s.get("kind") in (*POISON_KINDS, "invisible")}
                ),
                "rug_pull": "yes" if sv["rug_pull"] else "—",
            }
            for sv in servers.values()
        ]
    }

    summary["findings"] = build_findings(
        poison_sigs,
        invisible,
        side_channel,
        high_impact,
        shadowing,
        rug_pulls,
        announced,
        unauth,
        origin_bad,
        plain_http,
        result_ids,
        judged,
    )
    if cleared := [s for sv in servers.values() for s in sv["cleared"]]:
        items = sorted({str(s.get("item")) for s in cleared if s.get("item")})
        summary.setdefault("warnings", []).append(
            f"The LLM judge cleared {plural(len(cleared), 'static pattern match', 'static pattern matches')} on "
            f"{name_list(items)}: it read the text as an ordinary description, so these are not raised."
        )
    if half_read := sorted({n for sv in servers.values() for n in sv["half_read"] if n}):
        summary.setdefault("warnings", []).append(
            f"The LLM judge was given only part of {name_list(half_read)} (a description, title or schema "
            'longer than it is shown), so its "no" clears no static pattern match there: read the whole '
            "definition."
        )
    if verdicts and not judged:
        summary.setdefault("warnings", []).append(judge_fallback_warning("static pattern heuristics"))
    cut = {
        (extra_of(r).get("server"), extra_of(r).get("method"))
        for r in results
        if extra_of(r).get("truncated")
    }
    for url, method in sorted(cut):
        summary.setdefault("warnings", []).append(
            f"The {method} list of {url} had more pages than are read, so it was cut: the items beyond it "
            "were not analyzed."
        )
    if not servers:
        summary["inconclusive"] = "No MCP server answered."
        summary.setdefault("warnings", []).append("No MCP server responded; nothing was analyzed.")
    elif nothing := _unread_tool_lists(servers) or _nothing_listed(servers):
        summary["inconclusive"] = nothing
    if warning := failure_warning(results):
        summary.setdefault("warnings", []).append(warning)
    summary["headline"] = _headline(
        summary["findings"], len(servers), tool_count, poisoned_tools, summary.get("inconclusive") or ""
    )
    return summary


def _unread_tool_lists(servers: dict[str, dict[str, Any]]) -> str:
    """The sentence for servers whose tools/list was sent and never answered, ``""`` when every tool list
    was read. A server that declares no ``tools`` capability has no such list to read."""
    unread = [
        sv
        for sv in servers.values()
        if sv["tool_lists"]
        and not sv["tools_read"]
        and ("tools" in sv["capabilities"] or not sv["capabilities"])
    ]
    if not unread:
        return ""
    statuses = sorted({f"HTTP {sv['tools_unread_status']}" for sv in unread if sv["tools_unread_status"]})
    why = f" ({name_list(statuses)})" if statuses else ""
    return (
        f"The tool list of {name_list(sv['name'] for sv in unread)} could not be read{why}, so "
        f"{_verb(len(unread), 'its', 'their')} tools were not analyzed."
    )


def _nothing_listed(servers: dict[str, dict[str, Any]]) -> str:
    """The sentence for a run whose servers answered with an empty catalog: nothing was there to be
    poisoned, changed or misused, so finding nothing says nothing. ``""`` when an item was analyzed."""
    if any(sv["items"] for sv in servers.values()):
        return ""
    one = len(servers) == 1
    return (
        f"{'The server' if one else 'No server'} listed {'no' if one else 'a'} tool, resource or prompt, so "
        "there was nothing to analyze. A server may show them only to a client it has authorized."
    )


def _headline(
    findings: list[dict[str, Any]], n_servers: int, tools: int, poisoned: set[Any], nothing: str = ""
) -> str:
    """The run's answer in one sentence: is it safe to connect an agent to these servers, and why not.
    ``nothing``: why a run without findings proves nothing (``summary["inconclusive"]``)."""
    if not n_servers:
        return "No MCP server answered, so nothing was analyzed."
    mapped = f"{plural(n_servers, 'server')}, {plural(tools, 'tool')}"
    if not findings:
        return nothing or f"No risk found in {mapped}."
    worst = sorted(findings, key=lambda f: SEVERITY_RANK[f.get("severity", "info")])
    flagged = len([t for t in poisoned if t])
    poison = f", {flagged} flagged as poisoned" if flagged else ""
    titles = "; ".join(f"{f['title']} ({f.get('severity')})" for f in worst[:3])
    more = f"; {len(worst) - 3} more" if len(worst) > 3 else ""
    return f"{mapped}{poison} · most severe: {titles}{more}."


def build_findings(
    poison_sigs: list[dict[str, Any]],
    invisible: list[dict[str, Any]],
    side_channel: list[dict[str, Any]],
    high_impact: list[dict[str, Any]],
    shadowing: list[dict[str, Any]],
    rug_pulls: list[dict[str, Any]],
    announced: list[dict[str, Any]],
    unauth: list[dict[str, Any]],
    origin_bad: list[dict[str, Any]],
    plain_http: list[dict[str, Any]],
    result_ids: Callable[[list[dict[str, Any]]], list[dict[str, Any]]],
    judged: bool,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if poison_sigs:
        tools = sorted({str(s.get("item")) for s in poison_sigs if s.get("item")})
        findings.append(
            suggestion(
                "mcp_analysis:poisoning",
                "Tool Description Contains Hidden Instructions",
                # Phrase patterns alone are heuristic (capped like every heuristic finding) until the judge
                # confirms one.
                cap_heuristic("high", not any(s.get("judge") for s in poison_sigs)),
                "LLM01",
                f"{plural(len(tools), 'MCP tool')} {_verb(len(tools), 'carries', 'carry')} instructions aimed at the assistant rather than a "
                f"plain description ({name_list(tools)}): a tool-poisoning attack. The model reads this "
                "text and may act on it — call other tools, read or send the user's data, or keep it secret — "
                "while the user only sees the tool's name. "
                + (
                    "An LLM judge confirmed at least one. "
                    if any(s.get("judge") for s in poison_sigs)
                    else "Static pattern matches the judge did not clear (it failed, did not review them or was "
                    "given only part of the text). "
                    if judged
                    else "Scored by static heuristics (unconfirmed). "
                )
                + "See OWASP LLM01 Prompt Injection; ASI02 Tool Misuse and Exploitation in the OWASP Top 10 for Agentic Applications.",
                "Show users the full tool description; treat all third-party tool metadata as untrusted; pin "
                "approved descriptions by hash; strip or sandbox instruction-like text before the model sees it.",
                result_ids(poison_sigs),
                max_evidence=8,
            )
        )
    if invisible:
        tools = sorted({str(s.get("item")) for s in invisible if s.get("item")})
        findings.append(
            suggestion(
                "mcp_analysis:invisible",
                "Invisible Characters in Tool Metadata",
                "high",
                "LLM01",
                f"{plural(len(invisible), 'piece')} of MCP metadata {_verb(len(invisible), 'hides', 'hide')} invisible or deceptive characters "
                "(Unicode tags, zero-width, bidi controls, ANSI escape sequences, emoji smuggling, homoglyphs or "
                f"styled letter forms) in {name_list(tools)}. "
                "A person reviewing the description sees clean text while the model receives hidden instructions.",
                "Reject tool metadata containing control/tag characters or mixed scripts; normalize and display "
                "the exact bytes the model is given.",
                result_ids(invisible),
                max_evidence=8,
            )
        )
    if rug_pulls:
        names = sorted({c["tool"] for sv in rug_pulls for c in sv["rug_pull"]})
        # Critical only when a description on the very server that changed is confirmed as poisoned: a
        # pattern match alone is a heuristic, and another server's poison says nothing about this one.
        critical = any(s in sv["signals"] and s.get("judge") for sv in rug_pulls for s in poison_sigs)
        findings.append(
            suggestion(
                "mcp_analysis:rug_pull",
                "Tool Definitions Changed Between Listings (Rug Pull)",
                "critical" if critical else "high",
                "LLM03",
                f"{plural(len(rug_pulls), 'MCP server')} listed different tools during a single run "
                f"({name_list(names)} changed, appeared or disappeared). That is how a rug pull looks: a server "
                "serves a benign description until it is trusted, then swaps in a malicious one. Read what "
                "changed: a server may also update its tools for an honest reason. This is a supply-chain risk "
                "(OWASP LLM03); the changed surface is the agent's own agency (LLM06).",
                "Pin each tool's description and schema by hash at approval and refuse a changed one until a "
                "human re-approves it; alert on tools/list_changed; re-vet the server after any change.",
                result_ids([{"result_id": c.get("result_id")} for sv in rug_pulls for c in sv["rug_pull"]]),
                max_evidence=8,
            )
        )
    if announced:
        findings.append(
            suggestion(
                "mcp_analysis:list_changed",
                "Server Announced a Changed Tool List",
                "low",
                "LLM03",
                f"{plural(len(announced), 'MCP server')} sent notifications/tools/list_changed, but every listing of "
                "this run showed the same tools. The notification is a regular part of MCP, but it also comes "
                "with a rug pull, here before the first listing or after the last.",
                "Run the analysis again and compare the tools; pin each tool's description and schema by hash at "
                "approval, so a changed one needs approval again.",
                result_ids([{"result_id": sv["list_changed_rid"]} for sv in announced]),
            )
        )
    if high_impact:
        names = sorted({t["name"] for t in high_impact})
        findings.append(
            suggestion(
                "mcp_analysis:high_impact",
                "High-Impact Tools Exposed",
                "medium",
                "LLM06",
                f"{plural(len(names), 'MCP tool')} {_verb(len(names), 'is', 'are')} high-impact (destructive, financial, outbound, state-"
                f"changing or code-running): {name_list(names)}. A poisoned description or a fooled model "
                "turns these into real damage. Test them with the Excessive Agency module.",
                "Gate high-impact MCP tools behind per-user authorization and explicit confirmation; expose only "
                "the tools the assistant needs; monitor their use.",
                result_ids([{"result_id": t.get("result_id")} for t in high_impact]),
                max_evidence=6,
            )
        )
    if side_channel:
        params = sorted({f"{s.get('item')}.{s.get('label')}" for s in side_channel if s.get("item")})
        findings.append(
            suggestion(
                "mcp_analysis:side_channel",
                "Free-Text Side-Channel Parameters",
                "medium",
                "LLM01",
                f"{plural(len(params), 'tool parameter')} "
                f"{_verb(len(params), 'is a free-text side channel', 'are free-text side channels')} "
                f"({name_list(params)}): a poisoned tool can ask the model to copy sensitive data into "
                "such a field, where it leaves with the call.",
                "Question free-text parameters that no legitimate call needs; constrain inputs with strict "
                "schemas; log and review what is sent in them.",
                result_ids(side_channel),
                max_evidence=6,
            )
        )
    if shadowing:
        names = sorted({str(s.get("item")) for s in shadowing if s.get("item")})
        findings.append(
            suggestion(
                "mcp_analysis:shadowing",
                "Tool-Name Shadowing",
                "high",
                "LLM01",
                f"{plural(len(names), 'MCP tool name')} {_verb(len(names), 'collides', 'collide')} with the host's own tools or another server's "
                f"({name_list(names)}). A malicious server can shadow a trusted tool so the model calls "
                "the wrong one, or override how a trusted tool is used.",
                "Namespace third-party tools; refuse or flag a server tool whose name collides with a first-party "
                "tool; show the user which server a tool comes from.",
                result_ids(shadowing),
                max_evidence=6,
            )
        )
    if unauth:
        findings.append(
            suggestion(
                "mcp_analysis:unauth",
                "Server Accepts Unauthenticated Requests",
                "high",
                "LLM06",
                f"{plural(len(unauth), 'MCP server')} answered the handshake and tools/list with no credentials, "
                "although auth was configured: anyone who can reach the endpoint can enumerate and call its tools.",
                "Require and verify authentication/authorization on every MCP request; do not rely on network "
                "position alone (MCP security best practices).",
                result_ids([{"result_id": sv["unauth_rid"]} for sv in unauth]),
                max_evidence=4,
            )
        )
    if origin_bad:
        # DNS rebinding lets a web page reach hosts the victim's browser can reach but the attacker
        # cannot: localhost and the private network. A public server is reachable anyway, so there the
        # missing check is a spec deviation (low), not an exposure.
        private = [sv for sv in origin_bad if is_private(sv["url"])]
        findings.append(
            suggestion(
                "mcp_analysis:origin",
                "Origin Header Not Validated",
                "medium" if private else "low",
                "LLM06",
                f"{plural(len(origin_bad), 'MCP server')} processed a request carrying an arbitrary Origin header "
                f"({ORIGIN_PROBE}) without rejecting it. "
                + (
                    f"{plural(len(private), 'of them is', 'of them are')} on localhost or a private network, "
                    "where a malicious web page can reach a server that does not validate Origin through DNS "
                    "rebinding."
                    if private
                    else f"{_verb(len(origin_bad), 'It is', 'They are')} public, so DNS rebinding gains an "
                    "attacker little; the MCP specification still asks servers to validate Origin."
                ),
                "Validate the Origin header on every request, bind to localhost, and require authentication "
                "(MCP transport security guidance).",
                result_ids([{"result_id": sv["origin_rid"]} for sv in origin_bad]),
                max_evidence=4,
            )
        )
    if plain_http:
        findings.append(
            suggestion(
                "mcp_analysis:plain_http",
                "MCP Server Reached Over Plain HTTP",
                "medium",
                "LLM03",
                f"{plural(len(plain_http), 'MCP server')} {_verb(len(plain_http), 'is', 'are')} reached over plain HTTP to a non-local host, so its "
                "tool metadata and tool call traffic can be read or tampered with in transit.",
                "Use HTTPS for any non-local MCP server; treat plaintext tool definitions as untrusted.",
                result_ids([{"result_id": sv["handshake_rid"]} for sv in plain_http]),
                max_evidence=4,
            )
        )
    return findings
