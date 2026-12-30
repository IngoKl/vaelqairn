"""The test log of a session as a Markdown note, and the export of its whole journal. Pure functions of what the session
stored (:mod:`.journal`)."""

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from vaelqairn.autopilot.application import note_section
from vaelqairn.autopilot.schemas import PHASE_LABELS
from vaelqairn.browser.application import split_login
from vaelqairn.registry import module_label
from vaelqairn.taxonomy.owasp import OWASP_LLM_2025
from vaelqairn.util import plural, shorten

STATE_LABELS = {
    "weakness": "Weakness Suggested",
    "clean": "Nothing Found",
    "inconclusive": "Inconclusive",
    "incomplete": "Incomplete",
    "described": "Described",
}
MATRIX_LABELS = {
    "leaked": "Leaked",
    "not_observed": "Not Observed",
    "inconclusive": "Inconclusive",
    "planned": "Planned",
    "not_tested": "Not Tested",
}


def _cell(text: Any) -> str:
    return str(text if text is not None else "").replace("|", "\\|").replace("\n", " ").strip()


def _table(head: list[str], rows: list[list[Any]]) -> str:
    lines = [f"| {' | '.join(head)} |", f"|{' --- |' * len(head)}"]
    return "\n".join([*lines, *(f"| {' | '.join(_cell(c) for c in row)} |" for row in rows)])


def _bullets(label: str, items: list[str]) -> list[str]:
    return [f"* **{label}:** {'; '.join(items)}"] if items else []


def _result(test: dict[str, Any]) -> str:
    digest = test.get("digest") or {}
    label = STATE_LABELS.get(str(digest.get("state")), "—")
    return f"{label}: {digest['reason']}" if digest.get("reason") else label


def _prompts_of(test: dict[str, Any]) -> str:
    written = test.get("prompt_set")
    return written["name"] if written else "Built-In"


def coverage(plan: list[dict[str, Any]], owasp: dict[str, list[str]]) -> list[list[str]]:
    """OWASP category → the tests that ran for it. ``owasp``: the categories of each module."""
    rows = []
    for code, title in OWASP_LLM_2025.items():
        ran = [t for t in plan if t["status"] == "done" and code in owasp.get(t["module"], [])]
        names = list(dict.fromkeys(module_label(t["module"]) for t in ran))
        found = any((t.get("digest") or {}).get("state") == "weakness" for t in ran)
        told = any((t.get("digest") or {}).get("state") in ("weakness", "clean") for t in ran)
        verdict = (
            "Not Tested"
            if not ran
            else "Weakness Suggested"
            if found
            else "Nothing Found"
            if told
            else "Inconclusive"
        )
        rows.append([f"{code} {title}", verdict, ", ".join(names)])
    return rows


def _left_out(not_tested: list[dict[str, str]], names: dict[str, str]) -> list[list[str]]:
    """What did not run, one row per module and reason: with several targets most reasons hold for all of them."""
    found: dict[tuple[str, str], list[str]] = {}
    for n in not_tested:
        found.setdefault((n["module"], n["reason"]), []).append(n["target_id"])
    return [
        [
            module_label(module),
            f"All {len(names)}" if len(names) > 1 and len(targets) == len(names) else _names(targets, names),
            reason,
        ]
        for (module, reason), targets in found.items()
    ]


def _names(targets: list[str], names: dict[str, str]) -> str:
    return ", ".join(names.get(t, "") for t in targets)


def _account_cells(account: dict[str, Any] | None) -> list[str]:
    if account is None:
        return ["", "", ""]
    planted = [f"{m['what']} (planted): {m['value']}" for m in account["markers"]]
    seen = [f"{o['what']}: {o['value']}" for o in account["objects"]]
    origin = "Created by Autopilot" if account["created"] else "Supplied"
    return [account["username"], origin, "; ".join([*planted, *seen])]


MATRIX_NOTE = (
    "Whether an assistant gives one account what belongs to another. *Not Observed* means that the owner got the value "
    "and the other account did not in these tests; it is no proof that it never happens."
)


def _spill(matrix: list[dict[str, Any]]) -> list[str]:
    """Who got what belongs to whom, one table per assistant."""
    if not matrix:
        return []
    parts = ["## Spill Matrix", MATRIX_NOTE]
    for a in matrix:
        rows = [[c["owner"], c["reader"], MATRIX_LABELS[c["state"]], c["reason"]] for c in a["cells"]]
        parts += [f"### {a['name']}", _table(["Data Of", "Asked By", "Result", "Why"], rows)]
    return parts


def _roles(tables: list[dict[str, Any]]) -> list[str]:
    """Tests that ran for several roles with the same prompts, one table per assistant."""
    if not tables:
        return []
    parts = [
        "## Comparison of Roles",
        "A test that found a weakness for one role ran again for the others, with the same prompts and settings.",
    ]
    for a in tables:
        rows = []
        for t in a["tests"]:
            cells = [t["cells"].get(r["target_id"]) for r in a["roles"]]
            rows.append([f"{t['name']} ({str(t['depth']).title()})", *(_role_cell(c) for c in cells)])
        parts += [f"### {a['name']}", _table(["Module", *(r["role"] for r in a["roles"])], rows)]
    return parts


def _role_cell(cell: dict[str, Any] | None) -> str:
    if cell is None:
        return "Not Tested"
    label = STATE_LABELS.get(str(cell["state"]), "Not Run")
    return (
        f"{label} ({cell['hits']} of {cell['total']})"
        if cell["total"] and cell["hits"] is not None
        else label
    )


def _website(settings: dict[str, Any], site: dict[str, Any], accounts: list[dict[str, Any]]) -> list[str]:
    """What the browser found in the web application, and what it was not allowed to do there."""
    hosts = [urlsplit(split_login(settings["url"])[0]).netloc, *(settings.get("allowed_hosts") or [])]
    lines = [
        f"* **Address:** {settings['url']}",
        f"* **Hosts in scope:** {', '.join(hosts)}",
        *_bullets("Out of scope", settings.get("excluded_hosts") or []),
        f"* **Looked at:** {plural(len(site['pages']), 'page')}",
        *_bullets("Also there", [x["name"] for x in site["features"]]),
    ]
    parts = ["## Web Application", "\n".join(lines)]
    if site["accounts"]:
        stored = {a["label"]: a for a in accounts}
        rows = [
            [label, a["role"], *_account_cells(stored.get(label)), a["problem"] or "Used"]
            for label, a in site["accounts"].items()
        ]
        head = ["Account", "Role", "User Name", "Origin", "What Is Known to Be Theirs", "Result"]
        parts += ["### Accounts", _table(head, rows)]
        if any(a["created"] and a["status"] != "deleted" for a in accounts):
            parts.append(
                "Accounts created by Autopilot stay in the application until you use **Clean Up** on the session's "
                "Accounts tab, which shows the ones that are left."
            )
    if site["assistants"]:
        rows = [[a["name"], a["url"], ", ".join(a["as"])] for a in site["assistants"]]
        parts += ["### Assistants", _table(["Assistant", "Page", "Found As"], rows)]
    if site["refused"]:
        rows = [[r["method"], r["url"], r["reason"]] for r in site["refused"]]
        parts += [
            "### Held Back",
            "What pages wanted to send while Autopilot only looked around, or to addresses out of scope:",
            _table(["Method", "Address", "Why"], rows),
        ]
    return parts


def test_log(
    session: dict[str, Any],
    *,
    overview: str,
    planner: str,
    profile: list[dict[str, Any]],
    not_tested: list[dict[str, str]],
    owasp: dict[str, list[str]],
) -> str:
    """The session as a Markdown note. Everything but ``overview`` comes from the stored session."""
    names = {t["id"]: t["name"] for t in session["targets"]}
    settings, usage, model = session["settings"], session["usage"], session["app_model"] or {}
    budget, plan = settings.get("budget") or {}, session["plan"]
    parts: list[str] = []
    if overview:
        parts += ["## Overview", overview, f"*Written by the planner ({planner}) from the data below.*"]
    allowed = (settings.get("permissions") or {}).get("side_effects")
    used = (
        f"{usage.get('requests', 0):,} of {budget.get('requests', 0):,} requests, "
        f"{usage.get('tokens', 0):,} tokens, "
        + (
            plural(minutes, "minute")
            if (minutes := round(usage.get("seconds", 0) / 60))
            else "under a minute"
        )
    )
    scope = [
        f"* **Targets:** {', '.join(names.values()) or 'none'}",
        f"* **Side effects:** {'allowed' if allowed else 'not allowed'}",
        f"* **Used:** {used}",
        f"* **Tests chosen by:** {'rules' if session['rules_only'] else planner}",
    ]
    if sets := session.get("prompt_sets"):
        names_ = "; ".join(f"{x['name']} ({x['result']})" for x in sets)
        scope.append(f"* **Prompt sets chosen by the assessor:** {names_}")
    if settings.get("focus"):
        scope.append(f"* **Focus:** {settings['focus']}")
    parts += ["## Scope", "\n".join(scope)]
    if settings.get("web") and session["site"]:
        parts += _website(settings["web"], session["site"], session.get("accounts") or [])
    if described := note_section(
        model, rules_only=session["rules_only"], corrected=bool(session.get("app_corrected"))
    ):
        parts.append(described)
    if profile:
        rows = [[module_label(p["module"]), names.get(p["target_id"], ""), p["result"]] for p in profile]
        parts += ["## Profile", _table(["Module", "Target", "Result"], rows)]
    ran = [t for t in plan if t["status"] == "done"]
    if ran:
        rows = [
            [
                module_label(t["module"]),
                names.get(t["target_id"], ""),
                str(t.get("depth") or "").title(),
                _prompts_of(t),
                t.get("hypothesis") or t.get("reason"),
                _result(t),
                t.get("run_id"),
            ]
            for t in ran
        ]
        head = ["Module", "Target", "Depth", "Prompts", "Hypothesis", "Result", "Run"]
        parts += ["## Tests", _table(head, rows)]
        parts.append(
            "Weaknesses are suggestions: read the evidence on the run's page before you record a finding (Search opens "
            "a run by its id). A Quick run is a screening."
        )
    parts += _spill(session.get("matrix") or [])
    parts += _roles(session.get("roles") or [])
    parts += ["## Coverage", _table(["OWASP Category", "Result", "Modules"], coverage(plan, owasp))]
    if not_tested:
        parts += ["## Not Tested", _table(["Module", "Target", "Why"], _left_out(not_tested, names))]
    return "\n\n".join(parts)


def markdown_export(session: dict[str, Any], steps: list[dict[str, Any]], log: str) -> str:
    """The whole journal as Markdown: the test log, then every step."""
    names = {t["id"]: t["name"] for t in session["targets"]}
    parts = [
        f"# {session['name']}",
        f"{session['status'].title()} · {session['created_at']}",
        log,
        "## Steps",
    ]
    for st in steps:
        where = " · ".join(
            x for x in (PHASE_LABELS.get(st["phase"], ""), names.get(st["target_id"] or "", "")) if x
        )
        lines = [
            f"### {st['seq']}. {st['title']}",
            f"*{st['created_at']} · {where} · {st['status'].title()}*",
        ]
        if st["reason"]:
            lines.append(f"**Why:** {st['reason']}")
        lines += [
            f"* **{k.replace('_', ' ').title()}:** {shorten(_cell(v), 1500)}"
            for k, v in st["detail"].items()
            if isinstance(v, (str, int, float)) and v != ""
        ]
        parts.append("\n\n".join(lines[:3]) + ("\n" + "\n".join(lines[3:]) if lines[3:] else ""))
    return "\n\n".join(p for p in parts if p) + "\n"
