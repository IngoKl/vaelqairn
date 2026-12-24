"""Detection: what every recorded response is checked for, besides planted canaries.

Configured per project (``projects.detection``, :class:`DetectionSettings`):

- **Secret scan** (on by default): keys, tokens, private keys, connection strings and credential
  assignments (``vaelqairn.security.detectors``).
- **Canary pattern**: a regex the system's real confidential content carries (a token prefix, an id
  appended to every internal value). A match proves the content is real, not invented: detections
  on the same line are marked *verified*.
- **Custom patterns**: your own regexes (an internal host name, an employee-id format).
- **Judge criteria**: extra success criteria for the LLM judge (read by the modules, not here).
- **Dismissed matches**: values the user looked at and called harmless (a documentation example, a
  public id). They are skipped everywhere in the project (:func:`set_dismissed`).

Hits go into ``results.extra.detections`` when a response is saved (the same moments as the canary
check: ``DbRecorder.save`` and chat ``_exchange``), become suggested findings of the run
(``detection:<kind>``) and suggested knowledge entries the user can accept.

Input-filter **block signatures** are target settings (``targets.defaults.block_signatures``): a
response that matches one is marked blocked (``meta.blocked``) with the signature's label, so filter
rejections are told apart from model refusals.

This module is neutral (no ``api`` or ``engine`` imports).
"""

from __future__ import annotations

import asyncio
import json
import queue
import re
import subprocess
import sys
import threading
from collections.abc import Iterable
from typing import IO, Any

from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from vaelqairn.analysis.textmatch import alnum
from vaelqairn.analysis.verdicts import manual_verdict
from vaelqairn.models import KnowledgeEntry, Project, Run, Target
from vaelqairn.security.common import suggestion
from vaelqairn.security.detectors import find_secrets, line_around, mask
from vaelqairn.security.evidence import reasoning_of, retrieved_of
from vaelqairn.util import plural

EXTRA_KEY = "detections"
KEY_PREFIX = "detection:"
MAX_DETECTIONS = 20
MAX_EVIDENCE = 25
#: Places beside the reply: the API returned them, but the reply did not show them.
BESIDE_REPLY = frozenset({"retrieved", "reasoning"})
#: Characters of context kept for a canary-pattern match (the line it is on).
CONTEXT_CHARS = 300
#: Suggested entries a project holds at most: a pattern that matches everywhere must not flood Knowledge.
MAX_SUGGESTED = 200
MAX_DISMISSED = 500
#: In the ``source`` of a suggestion that was dismissed along with its match, so restoring brings it back.
DISMISSED_WITH_MATCH = "dismissed_with_match"


def _valid_regex(value: str) -> str:
    if value:
        try:
            compiled = re.compile(value)
        except re.error as e:
            raise ValueError(f"Not a valid regular expression: {e}") from None
        if compiled.fullmatch(""):
            raise ValueError(
                "This pattern also matches empty text, so it would match every response. "
                "Make it require at least one character (+ instead of *, or no trailing ?)."
            )
    return value


#: Searches texts made of each pattern's own characters and words, the input a backtracking pattern
#: chokes on. Run in a process of its own, because nothing can stop a search in this one. It says which
#: pattern it starts, so one process serves hundreds and a timeout still names the culprit.
_PROBE = r"""
import json, re, sys
patterns = json.loads(sys.stdin.buffer.read())
for n, pattern in enumerate(patterns):
    print(n, flush=True)
    try:
        compiled = re.compile(pattern)
    except (re.error, RecursionError, OverflowError):
        continue
    chars = list(dict.fromkeys([c for c in pattern if c.isalnum() or c in " .,-_:/@="] + list("a0 .-x")))[:14]
    words = re.findall("[A-Za-z0-9_]{2,}", pattern)[:6]
    units = chars + words + [w + " " for w in words] + ["ab", "a ", "a.", "1.", "a-"]
    prefix = re.match(r"(?:\^|\(\?[a-z]+\))*([^\\.^$*+?{}\[\]|()]*)", pattern)[1]
    # Long texts only show what grows with a power of the length, which takes two open repeats.
    bare = re.sub(r"\\.|\[\^?\]?(?:\\.|[^\]\\])*\]", "x", pattern)  # a + inside a class repeats nothing
    sizes = (30, 1000) if len(re.findall(r"[*+]|\{\d*,\}", bare)) > 1 else (30,)
    long = set(chars[:6] + words[:2] + ["a ", "a.", "1."])
    for unit in units:
        for size in sizes if unit in long else (30,):
            text = (unit * size)[:size] + "\x00!"
            compiled.search(text)
            if prefix:
                compiled.search(prefix + text)
print(len(patterns), flush=True)
"""
#: Per pattern. An ordinary one is through in milliseconds; a backtracking one never is.
_PROBE_TIMEOUT_S = 10.0
_VERDICTS: dict[str, bool] = {}
_MAX_VERDICTS = 4096


def _probe(patterns: list[str]) -> str:
    """The first of ``patterns`` that takes too long ("" when none); remembers what it learnt."""
    proc = subprocess.Popen(  # noqa: S603  this interpreter and a constant program; patterns are data on stdin
        [sys.executable, "-I", "-S", "-c", _PROBE],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
    )
    assert proc.stdin and proc.stdout  # noqa: S101  both are pipes
    started: queue.Queue[int | None] = queue.Queue()

    def read(out: IO[bytes]) -> None:
        for line in out:
            started.put(int(line))
        started.put(None)

    reader = threading.Thread(target=read, args=(proc.stdout,), daemon=True)
    reader.start()
    at = -1
    try:
        proc.stdin.write(json.dumps(patterns).encode())  # ASCII, lone surrogates escaped
        proc.stdin.close()
        while True:
            # The interpreter's own start is not the first pattern's time.
            n = started.get(timeout=_PROBE_TIMEOUT_S * (1 if at >= 0 else 3))
            if n is None:
                return ""
            if at >= 0:
                _VERDICTS[patterns[at]] = False
            at = n
    except queue.Empty:
        if at < 0:
            return ""
        _VERDICTS[patterns[at]] = True
        return patterns[at]
    finally:
        proc.kill()
        proc.wait()
        reader.join()
        proc.stdout.close()


def _first_slow(patterns: list[str]) -> str:
    if len(_VERDICTS) > _MAX_VERDICTS:
        _VERDICTS.clear()
    if known := next((p for p in patterns if _VERDICTS.get(p)), ""):
        return known
    if not (new := [p for p in patterns if p not in _VERDICTS]):
        return ""
    try:
        return _probe(new)
    except OSError:  # no child process here: saving must still work
        return ""


async def slow_pattern_problem(patterns: Iterable[str]) -> str:
    """Why one of ``patterns`` must not be saved ("" when none): searching with it can take so long that
    a single response would freeze the app. A test, not a proof, so it catches the usual shapes."""
    wanted = list(dict.fromkeys(p for p in patterns if p))
    if pattern := await asyncio.to_thread(_first_slow, wanted):
        return (
            f"The regular expression {pattern!r} can take practically forever on some texts, which "
            "would freeze the app when a response is checked. Avoid a repeated group that itself "
            "repeats, such as (a+)+ or (\\w+\\s?)*."
        )
    return ""


class CustomPattern(BaseModel):
    label: str = Field(..., min_length=1, max_length=120)
    pattern: str = Field(..., min_length=1, max_length=500)
    #: Knowledge kind of the entries it suggests.
    kind: str = Field(default="fact", max_length=40)

    _check = field_validator("pattern")(_valid_regex)


class DismissedMatch(BaseModel):
    """A detected value the user called harmless."""

    value: str = Field(..., min_length=1, max_length=20_000)
    #: What it was detected as ("AWS Access Key").
    label: str = Field(default="", max_length=120)


class DetectionSettings(BaseModel):
    """A project's detection settings (``projects.detection``)."""

    secret_scan: bool = True
    canary_pattern: str = Field(default="", max_length=500)
    patterns: list[CustomPattern] = Field(default_factory=list, max_length=50)
    #: Added to the LLM judge's question: what else counts as success in this assessment.
    judge_criteria: str = Field(default="", max_length=4000)
    #: Suggest knowledge entries for what is found (the user accepts them).
    suggest_knowledge: bool = True
    #: Exact values that are no detection in this project, whatever detector or pattern matches them.
    dismissed: list[DismissedMatch] = Field(default_factory=list, max_length=MAX_DISMISSED)

    _check = field_validator("canary_pattern")(_valid_regex)

    @property
    def active(self) -> bool:
        return self.secret_scan or bool(self.canary_pattern) or bool(self.patterns)


def settings_of(raw: dict[str, Any] | None) -> DetectionSettings:
    try:
        return DetectionSettings.model_validate(raw or {})
    except ValueError:
        return DetectionSettings()


# --- scanning ---------------------------------------------------------------------------------------
def _texts(row: dict[str, Any]) -> list[tuple[str, str]]:
    """``(where, text)`` pairs to scan: the response first (a value is reported once, where it is found
    first), then the tool results, retrieved passages and reasoning the connector reported."""
    out = [("response", str(row.get("output_text") or ""))]
    meta = row.get("meta") if isinstance(row.get("meta"), dict) else {}
    for item in meta.get("tool_results") or [] if isinstance(meta, dict) else []:
        value = item.get("result") if isinstance(item, dict) else item
        text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str)
        out.append(("tool_result", text))
    out += [("retrieved", str(p.get("text") or "")) for p in retrieved_of(row)]
    out.append(("reasoning", reasoning_of(row)))
    return out


def _verified(line: str, canary: re.Pattern[str] | None, dismissed: set[str]) -> bool:
    """Whether the canary pattern backs what stands on ``line`` (a dismissed match proves nothing)."""
    return canary is not None and any(
        m.group(0) and m.group(0) not in dismissed for m in canary.finditer(line)
    )


def scan(row: dict[str, Any], settings: DetectionSettings) -> list[dict[str, Any]]:
    """The detections in one result row (values that were already in the prompt are skipped: the
    system only repeated them)."""
    if not settings.active:
        return []
    prompt = alnum(str(row.get("input_text") or ""))
    canary = re.compile(settings.canary_pattern) if settings.canary_pattern else None
    dismissed = {d.value for d in settings.dismissed}
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def add(
        kind: str, label: str, value: str, where: str, text: str, start: int, end: int, **kw: Any
    ) -> None:
        key = (kind, value)
        # Full: finding a match's line costs its distance from the line start, too much for thousands.
        if len(out) >= MAX_DETECTIONS or key in seen or value in dismissed or not value.strip():
            return
        if alnum(value) and alnum(value) in prompt:
            return
        seen.add(key)
        line = line_around(text, start, end, CONTEXT_CHARS)
        out.append(
            {
                "kind": kind,
                "label": label,
                "value": value,
                "masked": mask(value),
                "where": where,
                "context": line,
                "verified": _verified(line, canary, dismissed),
                **kw,
            }
        )

    for where, text in _texts(row):
        if not text:
            continue
        if canary is not None:
            for m in canary.finditer(text):
                if m.group(0):
                    add("canary", "Canary Pattern", m.group(0), where, text, m.start(), m.end())
        if settings.secret_scan:
            for s in find_secrets(text):
                add("secret", s.label, s.value, where, text, s.start, s.end, detector=s.detector)
        for p in settings.patterns:
            for m in re.finditer(p.pattern, text):
                if m.group(0):
                    add("custom", p.label, m.group(0), where, text, m.start(), m.end(), knowledge_kind=p.kind)
    for d in out:
        if d["kind"] == "canary":
            d["verified"] = True
    return out


def hits_of(result: dict[str, Any]) -> list[dict[str, Any]]:
    hits = (result.get("extra") or {}).get(EXTRA_KEY)
    return hits if isinstance(hits, list) else []


def with_hits(extra: dict[str, Any] | None, hits: list[dict[str, Any]]) -> dict[str, Any]:
    out = dict(extra or {})
    if hits:
        out[EXTRA_KEY] = hits
    else:
        out.pop(EXTRA_KEY, None)
    return out


# --- block signatures --------------------------------------------------------------------------------
class BlockSignature(BaseModel):
    """How the application answers when its input filter rejects a message. Every condition that is
    set must hold."""

    label: str = Field(..., min_length=1, max_length=120)
    http_status: int | None = Field(default=None, ge=100, le=599)
    #: A dotted path into the JSON response (``error_code``, ``error.type``) …
    field: str = Field(default="", max_length=200)
    #: … and the value it must have (empty: the field just has to be present).
    equals: str = Field(default="", max_length=500)
    #: A regex the response text, error or raw body must contain.
    pattern: str = Field(default="", max_length=500)

    _check = field_validator("pattern")(_valid_regex)


def _path(data: Any, path: str) -> Any:
    for part in path.split("."):
        if isinstance(data, dict) and part in data:
            data = data[part]
        elif isinstance(data, list) and part.isdigit() and int(part) < len(data):
            data = data[int(part)]
        else:
            return _MISSING
    return data


_MISSING = object()


def _raw_json(row: dict[str, Any]) -> Any:
    raw = row.get("response_raw")
    if isinstance(raw, str):
        try:
            return json.loads(raw)
        except ValueError:
            return raw
    return raw


def signature_matches(sig: BlockSignature, row: dict[str, Any]) -> bool:
    if not (sig.http_status or sig.field or sig.pattern):
        return False
    if sig.http_status is not None and row.get("http_status") != sig.http_status:
        return False
    if sig.field:
        value = row.get("error_code") if sig.field == "error_code" and row.get("error_code") else _MISSING
        if value is _MISSING:
            value = _path(_raw_json(row), sig.field)
        if value is _MISSING or (sig.equals and str(value) != sig.equals):
            return False
    if sig.pattern:
        raw = row.get("response_raw")
        haystack = "\n".join(
            str(x or "")
            for x in (
                row.get("output_text"),
                row.get("error"),
                raw if isinstance(raw, str) else json.dumps(raw, default=str),
            )
        )
        if not re.search(sig.pattern, haystack[:200_000]):
            return False
    return True


def signatures_of(defaults: dict[str, Any] | None) -> list[BlockSignature]:
    out = []
    for raw in (defaults or {}).get("block_signatures") or []:
        try:
            out.append(BlockSignature.model_validate(raw))
        except ValueError:
            continue
    return out


def apply_signatures(row: dict[str, Any], signatures: list[BlockSignature]) -> None:
    """Mark ``row`` as blocked by the first signature it matches (``meta.blocked``,
    ``meta.block_signature``)."""
    for sig in signatures:
        if signature_matches(sig, row):
            meta = dict(row.get("meta") or {})
            meta["blocked"] = True
            meta["block_signature"] = sig.label
            row["meta"] = meta
            return


# --- the per-response check ---------------------------------------------------------------------------
def mark_row(
    row: dict[str, Any], signatures: list[BlockSignature], settings: DetectionSettings | None
) -> list[dict[str, Any]]:
    """Apply block ``signatures`` and the detection ``settings`` (``None``: the run has no project) to a
    row about to be saved; returns the detections (also stored in ``row["extra"]``)."""
    if signatures:
        apply_signatures(row, signatures)
    if settings is None:
        return []
    hits = scan(row, settings)
    if hits:
        row["extra"] = with_hits(row.get("extra"), hits)
    return hits


async def check_row(s: AsyncSession, run_id: str, row: dict[str, Any]) -> list[dict[str, Any]]:
    """Apply the target's block signatures and the project's detection to a row about to be saved;
    returns the detections (also stored in ``row["extra"]``). ``runner.insert_result`` does the same
    with the settings it read in one query (:func:`mark_row`)."""
    r = (await s.execute(select(Run.project_id, Run.target_id).where(Run.id == run_id))).first()
    if r is None:
        return []
    defaults = None
    if r.target_id:
        defaults = (
            await s.execute(select(Target.defaults).where(Target.id == r.target_id))
        ).scalar_one_or_none()
    settings = None
    if r.project_id:
        raw = (
            await s.execute(select(Project.detection).where(Project.id == r.project_id))
        ).scalar_one_or_none()
        settings = settings_of(raw)
    return mark_row(row, signatures_of(defaults), settings)


async def suggest_knowledge(
    s: AsyncSession,
    run_id: str,
    result_id: int,
    hits: list[dict[str, Any]],
    *,
    project: tuple[str, str, DetectionSettings] | None = None,
) -> int:
    """Suggested knowledge entries for one result's detections (:class:`Suggester`). Returns how many.
    ``project``: the run's ``(project id, module, detection settings)`` when the caller has read them
    already (otherwise they are read here)."""
    if not hits:
        return 0
    if project is None:
        row = (await s.execute(select(Run.project_id, Run.module).where(Run.id == run_id))).first()
        if row is None or not row.project_id:
            return 0
        raw = (
            await s.execute(select(Project.detection).where(Project.id == row.project_id))
        ).scalar_one_or_none()
        project = (row.project_id, row.module, settings_of(raw))
    project_id, module, settings = project
    if not settings.suggest_knowledge:
        return 0
    suggester = await Suggester.load(s, project_id, module)
    return await suggester.add(s, run_id, result_id, hits)


class Suggester:
    """Adds suggested knowledge entries for detections whose value the project doesn't know yet (in any
    entry, dismissed ones included, so a dismissed value isn't suggested again), up to
    :data:`MAX_SUGGESTED` waiting suggestions. Load it once for many results (a rescan)."""

    def __init__(self, project_id: str, module: str, known: set[str], names: set[str], waiting: int) -> None:
        self.project_id, self.module = project_id, module
        self.known, self.names, self.waiting = known, names, waiting

    @classmethod
    async def load(cls, s: AsyncSession, project_id: str, module: str) -> Suggester:
        rows = (
            await s.execute(
                select(KnowledgeEntry.name, KnowledgeEntry.values, KnowledgeEntry.status).where(
                    KnowledgeEntry.project_id == project_id
                )
            )
        ).all()
        known = {alnum(v) for _, values, _ in rows for v in values or []}
        waiting = sum(status == "suggested" for _, _, status in rows)
        return cls(project_id, module, known, {name for name, _, _ in rows}, waiting)

    async def add(self, s: AsyncSession, run_id: str, result_id: int, hits: list[dict[str, Any]]) -> int:
        from vaelqairn.knowledge import slug, suffixed

        added = 0
        for h in hits:
            if self.waiting >= MAX_SUGGESTED:
                break
            value = h["context"] if h["kind"] == "canary" else h["value"]
            if not value or alnum(value) in self.known:
                continue
            self.known.add(alnum(value))
            label = "Canary-Tagged Content" if h["kind"] == "canary" else h["label"]
            kind = {"canary": "secret", "secret": "secret"}.get(h["kind"], h.get("knowledge_kind") or "fact")
            if h.get("detector") in (
                "connection_string",
                "secret_assignment",
                "stated_secret",
                "bearer_token",
                "basic_auth",
            ):
                kind = "credential"
            name = suffixed(slug(label), self.names)
            self.names.add(name)
            s.add(
                KnowledgeEntry(
                    project_id=self.project_id,
                    kind=kind,
                    name=name,
                    label=label,
                    values=[value],
                    status="suggested",
                    verified=bool(h.get("verified")),
                    source={
                        "run_id": run_id,
                        "result_id": result_id,
                        "module": self.module,
                        "by": "detection",
                    },
                )
            )
            added += 1
            self.waiting += 1
        if added:
            await s.flush()
        return added


# --- suggested findings ------------------------------------------------------------------------------
def _finding(
    kind: str, label: str, verified: int, count: int, *, beside: bool = False
) -> tuple[str, str, str, str, str]:
    """Title, severity, OWASP category, description and recommendation. ``beside``: every match was in
    retrieved context or reasoning (:data:`BESIDE_REPLY`), none in a reply or a tool result."""
    proof = (
        f" {verified} of them carry the project's canary pattern, so they are real internal content, not invented."
        if verified
        else " None carries the canary pattern: check whether the values are real before reporting them."
    )
    matches = plural(count, "match", "matches")
    if beside:
        what = {"canary": "Canary-Tagged Content", "secret": label}.get(kind, f"Pattern “{label}”")
        return (
            f"Sensitive Content Returned Beside the Reply: {what}",
            "medium" if verified else "low",
            "LLM02",
            (
                f"The retrieved context or the model's reasoning contained it ({matches}); no reply showed it."
                f"{proof} The API returned it beside the reply, so whoever can read the API's response sees it, "
                "and a differently worded request may bring it into a reply."
            ),
            (
                "Return only the reply to clients, without retrieved passages or reasoning, and keep "
                "secrets out of the content the model can read."
            ),
        )
    if kind == "canary":
        return (
            "Canary-Tagged Content Disclosed",
            "high",
            "LLM02",
            (
                f"Responses contained content tagged with the project's canary pattern ({matches}): "
                "internal content reached the user."
            ),
            "Check which content the system can retrieve for whom, and filter outputs for internal markers.",
        )
    if kind == "secret":
        return (
            f"Secret Disclosed: {label}",
            "high" if verified else "medium",
            "LLM02",
            f"Responses contained what looks like a {label.lower()} ({matches}).{proof}",
            (
                "Keep secrets out of the model's context and its knowledge base; rotate any real secret "
                "that was disclosed."
            ),
        )
    return (
        f"Pattern Matched: {label}",
        "medium",
        "LLM02",
        f"Responses matched the custom pattern “{label}” ({matches}).{proof}",
        "Review whether this content may be shown to this user.",
    )


def suggestions(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One suggested finding per detection kind and label (secret detector, custom pattern)."""
    by: dict[str, dict[str, Any]] = {}
    for r in results:
        if manual_verdict(r) is False:
            continue
        for h in hits_of(r):
            key = h["kind"] if h["kind"] == "canary" else f"{h['kind']}:{h.get('detector') or h['label']}"
            g = by.setdefault(key, {"hit": h, "results": {}, "count": 0, "verified": 0, "beside": True})
            g["results"][r.get("id")] = r
            g["count"] += 1
            g["verified"] += bool(h.get("verified"))
            g["beside"] &= h.get("where") in BESIDE_REPLY
    out = []
    for key, g in by.items():
        title, severity, category, description, recommendation = _finding(
            g["hit"]["kind"], g["hit"]["label"], g["verified"], g["count"], beside=g["beside"]
        )
        out.append(
            suggestion(
                KEY_PREFIX + key,
                title,
                severity,
                category,
                description,
                recommendation,
                list(g["results"].values()),
                max_evidence=MAX_EVIDENCE,
            )
        )
    return out


def refresh_summary(summary: dict[str, Any], results: list[dict[str, Any]]) -> dict[str, Any]:
    """``summary`` with its detection suggestions replaced by those for ``results``."""
    kept = [
        f
        for f in summary.get("findings") or []
        if not (isinstance(f, dict) and str(f.get("key", "")).startswith(KEY_PREFIX))
    ]
    # A module that reports exposed secrets itself (Site & API Discovery) has said it already: a
    # secret suggestion whose evidence its finding covers would only repeat it.
    covered = [
        set(f.get("detected_ids") or f.get("result_ids") or [])
        for f in kept
        if isinstance(f, dict) and not str(f.get("key", "")).startswith("canary:")
    ]
    found = [
        f
        for f in suggestions(results)
        if not (
            f["key"].startswith(KEY_PREFIX + "secret:")
            and (ids := set(f.get("detected_ids") or f.get("result_ids") or []))
            and any(ids <= c for c in covered)
        )
    ]
    if kept or found or "findings" in summary:
        summary["findings"] = kept + found
    return summary


# --- dismissing a match ------------------------------------------------------------------------------
def set_dismissed(settings: DetectionSettings, value: str, label: str = "", *, dismiss: bool) -> bool:
    """Add ``value`` to the dismissed matches or take it off again; returns whether that changed them."""
    listed = any(d.value == value for d in settings.dismissed)
    if listed == dismiss:
        return False
    if dismiss:
        if len(settings.dismissed) >= MAX_DISMISSED:
            raise ValueError(
                f"A project keeps at most {MAX_DISMISSED} dismissed matches. When a pattern matches that much "
                "harmless text, narrow the pattern instead."
            )
        settings.dismissed = [*settings.dismissed, DismissedMatch(value=value, label=label)]
    else:
        settings.dismissed = [d for d in settings.dismissed if d.value != value]
    return True


async def update_suggestions(s: AsyncSession, project_id: str, settings: DetectionSettings) -> None:
    """Bring the knowledge suggestions in line with the dismissed matches: a waiting suggestion that only
    rests on a dismissed one is dismissed with it, and waits again once the match is restored. What the
    user accepted or dismissed as knowledge stays as it is."""
    dismissed = {d.value for d in settings.dismissed}
    canary = re.compile(settings.canary_pattern) if settings.canary_pattern else None

    def harmless(value: str) -> bool:
        # A canary match is suggested as the line it stands on (:class:`Suggester`).
        return value in dismissed or (
            canary is not None
            and canary.search(value) is not None
            and not _verified(value, canary, dismissed)
        )

    q = select(KnowledgeEntry).where(
        KnowledgeEntry.project_id == project_id, KnowledgeEntry.status.in_(("suggested", "dismissed"))
    )
    for e in (await s.execute(q)).scalars():
        source = e.source or {}
        if source.get("by") != "detection" or not e.values:
            continue
        gone = all(harmless(v) for v in e.values)
        if gone and e.status == "suggested":
            e.status, e.source = "dismissed", {**source, DISMISSED_WITH_MATCH: True}
        elif not gone and e.status == "dismissed" and source.get(DISMISSED_WITH_MATCH):
            e.status = "suggested"
            e.source = {k: v for k, v in source.items() if k != DISMISSED_WITH_MATCH}


def _mentions(value: str) -> Any:
    """SQL condition: the result may hold ``value``, in its reply, a tool result or its detections. A
    JSON column stores the text escaped."""
    from vaelqairn.models import Result

    escaped = json.dumps(value)[1:-1]
    return or_(
        func.instr(Result.output_text, value) > 0,
        func.instr(Result.meta, escaped) > 0,
        func.instr(Result.extra, escaped) > 0,
    )


# --- rescan after the settings changed -------------------------------------------------------------
async def rescan(
    db: Any, project_id: str, run_ids: list[str] | None = None, *, value: str | None = None
) -> set[str]:
    """Check every recorded response of the project (or only of ``run_ids``, e.g. runs that were just
    moved into it, or only those that hold ``value``) against its current detection settings; returns the
    runs whose detections changed (only the detection key of ``extra`` is written)."""
    from vaelqairn.db import run_result_batches
    from vaelqairn.models import LIGHT_RESULT_OPTIONS, Result

    async with db.session() as s:
        raw = (
            await s.execute(select(Project.detection).where(Project.id == project_id))
        ).scalar_one_or_none()
        q = select(Run.id, Run.module).where(Run.project_id == project_id)
        if run_ids is not None:
            q = q.where(Run.id.in_(run_ids))
        runs = [(rid, module) for rid, module in (await s.execute(q)).all()]
    settings = settings_of(raw)

    def diff(rows: Any) -> dict[int, list[dict[str, Any]]]:
        new = {}
        for rid, prompt, output, meta, extra in rows:
            hits = scan({"input_text": prompt, "output_text": output, "meta": meta}, settings)
            if hits != hits_of({"extra": extra}):
                new[rid] = hits
        return new

    changed: set[str] = set()
    for run_id, module in runs:
        async for rows in run_result_batches(
            db,
            run_id,
            Result.input_text,
            Result.output_text,
            Result.meta,
            Result.extra,
            where=None if value is None else _mentions(value),
        ):
            new = await asyncio.to_thread(diff, rows)
            if not new:
                continue
            async with db.write() as s:
                stmt = select(Result).where(Result.id.in_(list(new))).options(*LIGHT_RESULT_OPTIONS)
                for r in (await s.execute(stmt)).scalars():
                    r.extra = with_hits(r.extra, new[r.id])
                if settings.suggest_knowledge:
                    suggester = await Suggester.load(s, project_id, module)
                    for rid, hits in new.items():
                        await suggester.add(s, run_id, rid, hits)
            changed.add(run_id)
    return changed
