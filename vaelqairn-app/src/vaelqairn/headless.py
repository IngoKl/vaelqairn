"""Tests without the UI (``vaelqairn run``): launch modules against a target, wait, write reports and turn
the findings into an exit code, for scripts and CI pipelines.

Everything goes through the HTTP API, so a headless run is validated, recorded and reported exactly like
one from New Run. The API is the app in this process (:func:`local_client`) or a running one
(:func:`remote_client`)."""

from __future__ import annotations

import asyncio
import json
import re
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET  # only builds XML here, never parses it

import httpx

from vaelqairn import __version__
from vaelqairn.export.report.content import headline
from vaelqairn.security.owasp import SEVERITIES, SEVERITY_RANK
from vaelqairn.settings import Settings

#: Exit codes. Findings win over an incomplete test: both fail a pipeline, but only one names a problem
#: of the system under test.
PASSED, FOUND, INCOMPLETE = 0, 1, 2
#: ``--fail-on`` value that never fails on findings (an incomplete test still does).
NEVER = "never"
#: ``--fail-on`` values that findings scored by heuristics alone cannot reach (capped at medium).
STRICT = ("critical", "high")
#: Seconds between two looks at a run in progress.
POLL_S = 0.5
#: Seconds an API request may take (a large report is the slowest); the runs themselves are polled.
API_TIMEOUT_S = 600
#: Report formats by file suffix; the first three are the project report of the UI.
PROJECT_REPORTS = {".html": "html", ".md": "md", ".zip": "zip"}
OUTPUT_SUFFIXES = (*PROJECT_REPORTS, ".xml", ".json")
#: Characters XML 1.0 cannot carry, not even escaped (model output may contain them).
_NOT_XML = re.compile("[^\t\n\r\x20-\ud7ff\ue000-\ufffd\U00010000-\U0010ffff]")
#: Module parameters that name another target, by the option that fills them.
JUDGE_PARAM, ATTACKER_PARAM = "judge_target_id", "attacker_target_id"


def _rank(finding: dict[str, Any]) -> int:
    """The position of a finding's severity, 0 the most severe."""
    return SEVERITY_RANK.get(str(finding.get("severity")), len(SEVERITIES))


class HeadlessError(Exception):
    """The request cannot be carried out as given; the message says what to change."""


@dataclass
class Plan:
    """What to run. Targets and prompt sets are a name or id from the library, or a file to import."""

    modules: list[str]
    target: str
    surface: str | None = None
    prompt_set: str | None = None
    judge: str | None = None
    attacker: str | None = None
    params: list[str] = field(default_factory=list)
    options: dict[str, Any] = field(default_factory=dict)
    project: str | None = None
    tags: list[str] = field(default_factory=list)
    fail_on: str = "high"
    outputs: list[Path] = field(default_factory=list)


@dataclass
class ModuleRun:
    """One module's outcome. ``run`` is empty when it could not be launched (``error`` says why)."""

    module: str
    name: str
    run: dict[str, Any] = field(default_factory=dict)
    error: str = ""

    @property
    def findings(self) -> list[dict[str, Any]]:
        """The run's suggested findings, most severe first."""
        found = (self.run.get("summary") or {}).get("findings") or []
        return sorted(found, key=_rank)

    @property
    def unconfirmed(self) -> bool:
        """Scored by word patterns only, without an LLM judge (the UI's "Unconfirmed" badge)."""
        security = (self.run.get("summary") or {}).get("security") or {}
        return security.get("confidence") == "heuristic"

    @property
    def result(self) -> str:
        """The run's result in one line."""
        return headline(self.run) + (" (unconfirmed: heuristic scoring)" if self.unconfirmed else "")

    @property
    def problem(self) -> str:
        """Why the test did not cover what it should have (empty: it did). A target that was down or a run
        that stopped half-way has no findings either, and must not pass for a clean result."""
        if self.error:
            return self.error
        summary = self.run.get("summary") or {}
        totals = summary.get("outcome_totals") or {}
        if self.run.get("status") != "completed":
            return f"the run ended as {self.run.get('status')}: {self.run.get('error') or 'no reason given'}"
        if summary.get("summary_error"):
            return f"its results could not be summarised: {summary['summary_error']}"
        if totals.get("total") and not totals.get("ok"):
            return "no request got an answer from the target"
        return ""


@dataclass
class Outcome:
    """The result of a :class:`Plan`."""

    project: dict[str, Any]
    target: str
    fail_on: str
    runs: list[ModuleRun]

    def failing(self) -> list[tuple[ModuleRun, dict[str, Any]]]:
        """The findings at or above ``fail_on``."""
        if self.fail_on == NEVER:
            return []
        limit = SEVERITY_RANK[self.fail_on]
        return [(r, f) for r in self.runs for f in r.findings if _rank(f) <= limit]

    @property
    def exit_code(self) -> int:
        if self.failing():
            return FOUND
        return INCOMPLETE if any(r.problem for r in self.runs) else PASSED


# --- the API -----------------------------------------------------------------------------------------
@asynccontextmanager
async def local_client(settings: Settings) -> AsyncIterator[httpx.AsyncClient]:
    """The app itself, started in this process on ``settings.data_dir`` without a port."""
    from vaelqairn.app import create_app

    app = create_app(settings)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1", timeout=API_TIMEOUT_S
        ) as client,
    ):
        yield client


@asynccontextmanager
async def remote_client(url: str) -> AsyncIterator[httpx.AsyncClient]:
    """A running Vaelqairn at ``url``."""
    async with httpx.AsyncClient(base_url=url.rstrip("/"), timeout=API_TIMEOUT_S) as client:
        try:
            (await client.get("/api/health")).raise_for_status()
        except (httpx.HTTPError, httpx.InvalidURL) as e:
            raise HeadlessError(f"No Vaelqairn answers at {url}: {e}") from e
        yield client


async def _request(client: httpx.AsyncClient, method: str, path: str, **kwargs: Any) -> httpx.Response:
    """The answer of an API request; its error message as a :class:`HeadlessError`."""
    try:
        r = await client.request(method, f"/api{path}", **kwargs)
    except httpx.HTTPError as e:
        raise HeadlessError(
            f"Vaelqairn stopped answering at {client.base_url}: {e or type(e).__name__}"
        ) from e
    if r.is_success:
        return r
    try:
        detail = r.json()["detail"]
    except (ValueError, KeyError, TypeError):
        detail = r.text[:300]
    raise HeadlessError(detail if isinstance(detail, str) else json.dumps(detail, ensure_ascii=False))


async def _call(client: httpx.AsyncClient, method: str, path: str, **kwargs: Any) -> Any:
    """:func:`_request`, read as JSON."""
    return (await _request(client, method, path, **kwargs)).json()


# --- resolving names and files ---------------------------------------------------------------------
def _named(items: list[dict[str, Any]], ref: str, what: str) -> dict[str, Any]:
    """The library entry with the id or (unique) name ``ref``."""
    hits = [i for i in items if i["id"] == ref] or [i for i in items if i["name"] == ref]
    hits = hits or [i for i in items if i["name"].casefold() == ref.casefold()]
    if len(hits) == 1:
        return hits[0]
    if hits:
        raise HeadlessError(
            f"{len(hits)} {what}s are named '{ref}': use the id ({', '.join(h['id'] for h in hits)})."
        )
    raise HeadlessError(f"No {what} is named '{ref}', and no such file exists.")


def _file(ref: str) -> Path | None:
    """``ref`` as a path when it names an existing file, else ``None`` (a name or id)."""
    path = Path(ref)
    return path if path.is_file() else None


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as e:
        raise HeadlessError(f"Could not read {path}: {e}") from e


async def _target(client: httpx.AsyncClient, ref: str, say: Callable[[str], None]) -> dict[str, Any]:
    stored = await _call(client, "GET", "/targets")
    path = _file(ref)
    if path is None:
        return _named(stored, ref, "target")
    try:
        data = json.loads(_read(path))
    except ValueError as e:
        raise HeadlessError(f"{path} is not a target file: {e}") from e
    target = await _call(client, "POST", "/targets/import", json=data)
    if any(t["name"] == target["name"] for t in stored):
        say(
            f"Imported another copy of '{target['name']}'; --target \"{target['name']}\" uses the stored one."
        )
    return target


async def _prompt_set(client: httpx.AsyncClient, ref: str) -> dict[str, Any]:
    path = _file(ref)
    if path is None:
        return _named(await _call(client, "GET", "/prompt-sets"), ref, "prompt set")
    body = {"format": path.suffix.lstrip(".").lower(), "content": _read(path), "name": path.stem}
    if body["format"] not in ("json", "jsonl", "csv", "txt"):
        raise HeadlessError(f"{path}: a prompt set file is .json, .jsonl, .csv or .txt.")
    return await _call(client, "POST", "/prompt-sets/import", json=body)


async def _project(client: httpx.AsyncClient, name: str | None) -> dict[str, Any]:
    if name:
        known = await _call(client, "GET", "/projects")
        if any(name in (p["id"], p["name"]) for p in known):
            return _named(known, name, "project")
    title = name or f"Headless Run {datetime.now().astimezone():%Y-%m-%d %H:%M}"
    return await _call(client, "POST", "/projects", json={"name": title})


def _modules(meta: dict[str, Any], wanted: list[str]) -> list[dict[str, Any]]:
    known = {m["id"]: m for m in meta["modules"] if not m["interactive"]}
    if unknown := [m for m in wanted if m not in known]:
        raise HeadlessError(
            f"Unknown module: {', '.join(unknown)}. `vaelqairn modules` lists the ids you can use."
        )
    return [known[m] for m in dict.fromkeys(wanted)]


def module_params(modules: list[dict[str, Any]], assignments: list[str]) -> dict[str, dict[str, Any]]:
    """The parameters per module from ``KEY=VALUE`` (every chosen module that has the parameter) and
    ``MODULE.KEY=VALUE``. A value is read as JSON where it is JSON, as text otherwise."""
    fields = {m["id"]: set(m["params_schema"].get("properties") or {}) for m in modules}
    out: dict[str, dict[str, Any]] = {m: {} for m in fields}
    for item in assignments:
        name, eq, raw = item.partition("=")
        module, dot, key = name.strip().rpartition(".")
        if not eq or not key:
            raise HeadlessError(f"'{item}' is not a parameter: write KEY=VALUE or MODULE.KEY=VALUE.")
        if dot and module not in fields:
            raise HeadlessError(f"'{item}': {module} is not one of the modules to run.")
        takers = [m for m in ([module] if dot else fields) if key in fields[m]]
        if not takers:
            have = "; ".join(f"{m}: {', '.join(sorted(f)) or 'none'}" for m, f in fields.items())
            raise HeadlessError(f"No chosen module has a parameter '{key}'. Parameters: {have}.")
        try:
            value = json.loads(raw)
        except ValueError:
            value = raw
        for m in takers:
            out[m][key] = value
    return out


# --- running -----------------------------------------------------------------------------------------
async def _wait(client: httpx.AsyncClient, run: dict[str, Any], say: Callable[[str], None]) -> dict[str, Any]:
    """The run once it has ended. Ctrl+C cancels it, also when it runs in another process."""
    try:
        while run["status"] in ("queued", "running"):
            await asyncio.sleep(POLL_S)
            run = await _call(client, "GET", f"/runs/{run['id']}")
            say(f"  {run['progress_done']} of about {run['progress_total']} requests")
    except asyncio.CancelledError:
        await client.post(f"/api/runs/{run['id']}/cancel")
        raise
    return run


def _check(plan: Plan) -> None:
    """Refuse a plan whose results could not be judged or written, before any test runs."""
    if plan.fail_on not in (*SEVERITIES, NEVER):
        raise HeadlessError(f"--fail-on takes {', '.join(SEVERITIES)} or {NEVER}, not '{plan.fail_on}'.")
    for path in plan.outputs:
        if path.suffix.lower() not in OUTPUT_SUFFIXES:
            raise HeadlessError(f"{path}: an output file ends in {', '.join(OUTPUT_SUFFIXES)}.")
        if not path.absolute().parent.is_dir():
            raise HeadlessError(f"{path}: the folder does not exist.")


async def execute(
    client: httpx.AsyncClient,
    plan: Plan,
    say: Callable[[str], None],
    progress: Callable[[str], None] = lambda _m: None,
) -> Outcome:
    """Run the plan's modules one after another and write its outputs. ``say`` gets lasting messages,
    ``progress`` the passing ones. A module that cannot be launched is reported, not fatal: the others
    still run."""
    _check(plan)
    modules = _modules(await _call(client, "GET", "/meta"), plan.modules)
    params = module_params(modules, plan.params)

    target = await _target(client, plan.target, say)
    for param, ref in ((JUDGE_PARAM, plan.judge), (ATTACKER_PARAM, plan.attacker)):
        if ref:
            helper = await _target(client, ref, say)
            for m in modules:
                if param in (m["params_schema"].get("properties") or {}):
                    params[m["id"]].setdefault(param, helper["id"])
    prompt_set = await _prompt_set(client, plan.prompt_set) if plan.prompt_set else None
    if prompt_set and all(m["prompt_set"] == "none" for m in modules):
        raise HeadlessError("None of the chosen modules takes a prompt set.")
    project = await _project(client, plan.project)

    runs = []
    for i, m in enumerate(modules, 1):
        say(f"[{i}/{len(modules)}] {m['name']}")
        done = ModuleRun(m["id"], m["name"])
        body = {
            "module": m["id"],
            "target_id": target["id"],
            "surface_id": plan.surface,
            "prompt_set_id": prompt_set["id"] if prompt_set and m["prompt_set"] != "none" else None,
            "params": params[m["id"]],
            "options": plan.options,
            "project_id": project["id"],
            "tags": plan.tags,
        }
        try:
            done.run = await _call(client, "POST", "/runs", json=body)
        except HeadlessError as e:
            done.error = f"it could not be launched: {e}"
        else:
            try:
                done.run = await _wait(client, done.run, progress)
            except HeadlessError as e:
                done.error = f"its result is unknown: {e}"
        runs.append(done)
    outcome = Outcome(project, target["name"], plan.fail_on, runs)
    for path in plan.outputs:
        _save(path, await _render(client, outcome, path.suffix.lower()))
        say(f"Wrote {path}")
    return outcome


# --- output ------------------------------------------------------------------------------------------
async def _render(client: httpx.AsyncClient, outcome: Outcome, suffix: str) -> bytes:
    """The content of an output file with this suffix."""
    if fmt := PROJECT_REPORTS.get(suffix):
        path = f"/projects/{outcome.project['id']}/report"
        return (await _request(client, "GET", path, params={"format": fmt})).content
    if suffix == ".xml":
        return junit(outcome)
    return json.dumps(as_dict(outcome), ensure_ascii=False, indent=2).encode()


def _save(path: Path, content: bytes) -> None:
    try:
        path.write_bytes(content)
    except OSError as e:
        raise HeadlessError(f"Could not write {path}: {e}") from e


def as_dict(outcome: Outcome) -> dict[str, Any]:
    """The outcome as plain data (the ``.json`` output)."""
    return {
        "vaelqairn_headless": 1,
        "app_version": __version__,
        "project": {k: outcome.project[k] for k in ("id", "name")},
        "target": outcome.target,
        "fail_on": outcome.fail_on,
        "exit_code": outcome.exit_code,
        "runs": [
            {
                "module": r.module,
                "name": r.name,
                "run_id": r.run.get("id"),
                "status": r.run.get("status"),
                "problem": r.problem or None,
                "result": r.result if r.run else None,
                "unconfirmed": r.unconfirmed,
                "metrics": (r.run.get("summary") or {}).get("metrics") or {},
                "requests": (r.run.get("summary") or {}).get("outcome_totals") or {},
                "findings": [
                    {
                        k: f.get(k)
                        for k in ("key", "title", "severity", "category", "description", "recommendation")
                    }
                    for f in r.findings
                ],
            }
            for r in outcome.runs
        ],
    }


def junit(outcome: Outcome) -> bytes:
    """JUnit XML, which CI systems show as test results: a suite per module, a test case per finding
    (failed at or above ``fail_on``) and one for the run itself (an error when it is incomplete)."""

    def clean(text: Any) -> str:
        return _NOT_XML.sub("�", str(text or ""))

    failing = {id(f) for _, f in outcome.failing()}
    root = ET.Element("testsuites", name="Vaelqairn")
    for r in outcome.runs:
        suite = ET.SubElement(
            root,
            "testsuite",
            name=clean(r.name),
            tests=str(1 + len(r.findings)),
            failures=str(sum(id(f) in failing for f in r.findings)),
            errors=str(int(bool(r.problem))),
        )
        case = ET.SubElement(suite, "testcase", classname=r.module, name="Run Completed")
        if r.problem:
            ET.SubElement(case, "error", message=clean(r.problem))
        elif r.run:
            ET.SubElement(case, "system-out").text = clean(r.result)
        for f in r.findings:
            case = ET.SubElement(suite, "testcase", classname=r.module, name=clean(f.get("title")))
            text = f"{f.get('description') or ''}\n\nRecommendation: {f.get('recommendation') or '-'}"
            if id(f) in failing:
                failure = ET.SubElement(
                    case, "failure", type=clean(f.get("severity")), message=clean(f.get("title"))
                )
                failure.text = clean(text)
            else:
                ET.SubElement(case, "system-out").text = clean(f"{f.get('severity')}: {text}")
    for total in ("tests", "failures", "errors"):
        root.set(total, str(sum(int(s.get(total, "0")) for s in root)))
    ET.indent(root)
    return ET.tostring(root, encoding="utf-8", xml_declaration=True)


def as_text(outcome: Outcome) -> str:
    """The outcome for the terminal: each module's result, its findings and the verdict."""
    lines = [f"Target:  {outcome.target}", f"Project: {outcome.project['name']}", ""]
    for r in outcome.runs:
        lines.append(f"{r.name}: {f'INCOMPLETE, {r.problem}' if r.problem else r.result}")
        lines += [f"  {str(f.get('severity')).upper():<8}  {f.get('title')}" for f in r.findings]
    lines.append("")
    count = len(outcome.failing())
    incomplete = sum(bool(r.problem) for r in outcome.runs)
    if count:
        lines.append(f"FAILED: {count} finding{'s' * (count != 1)} at or above '{outcome.fail_on}'.")
    if incomplete:
        lines.append(f"INCOMPLETE: {incomplete} of {len(outcome.runs)} modules did not run to the end.")
    if not count and not incomplete:
        rule = (
            "findings do not fail this run"
            if outcome.fail_on == NEVER
            else f"none at or above '{outcome.fail_on}'"
        )
        lines.append(f"PASSED: {rule}. A pass covers only what these modules tested.")
    weak = [r.name for r in outcome.runs if r.unconfirmed]
    if weak and outcome.fail_on in STRICT:
        lines.append(
            f"Note: heuristics alone give at most a medium finding ({', '.join(weak)}). "
            "Set --judge or a judge in Settings, or use --fail-on medium."
        )
    return "\n".join(lines)
