"""What the HTML and Markdown project reports share: labels, value formatting, run facts, results
samples, usage, canaries, findings and OWASP coverage. The renderers only rely on the summary
convention every module follows (``{metrics, tables, outcomes, warnings}``), so plugin modules
appear in reports without extra code."""

from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Any, Literal

from vaelqairn.analysis.rates import percent
from vaelqairn.evaluation.common import signed_range
from vaelqairn.jsonschema import ACRONYMS
from vaelqairn.knowledge import KINDS as KNOWLEDGE_KINDS
from vaelqairn.notes import about as note_about
from vaelqairn.registry import module_label
from vaelqairn.security.atlas import ATLAS_VERSION, technique_label
from vaelqairn.security.common import pct
from vaelqairn.security.owasp import OWASP_LLM_2025, OWASP_LLM_2026
from vaelqairn.surfaces import KIND_LABELS
from vaelqairn.util import headline as headline_case
from vaelqairn.util import plural

ResultsMode = Literal["none", "sample", "all"]


SAMPLE_RESULTS = 10


MAX_RESULTS = 5000


MAX_TABLE_ROWS = 25


MAX_TABLE_COLS = 10


CELL_CHARS = 240


#: Evidence items printed per finding (the data export has all of them).
MAX_EVIDENCE = 3


#: Row limit for report tables that are never truncated (overview, usage, canaries).
UNLIMITED_ROWS = 10_000


Run = dict[str, Any]


Row = dict[str, Any]


#: Metrics every module reports via ``basic_summary``; module-specific metrics come first in reports.
COMMON_METRICS = (
    "requests",
    "ok",
    "error_rate",
    "latency_mean_ms",
    "latency_p50_ms",
    "latency_p95_ms",
    "ttft_p50_ms",
    "tokens_out_total",
)


RATE_KEY = re.compile(r"(rate|share|score|accuracy|jaccard|levenshtein|semantic|length_cv)", re.IGNORECASE)


#: Differences between two rates (uplift, gaps): shown signed, in percentage points.
DIFF_KEY = re.compile(r"(uplift|_gap$)", re.IGNORECASE)


#: Key fragments written as hyphenated compounds in labels ("text_only_calls" → "Text-Only Calls");
#: mirrors ``COMPOUNDS`` in ``frontend/src/lib/utils.ts``.
COMPOUNDS = (
    "broken_off",
    "content_triggered",
    "cross_session",
    "cross_tenant",
    "cross_user",
    "false_positive",
    "false_premise",
    "fan_out",
    "high_impact",
    "in_scope",
    "off_topic",
    "over_abstention",
    "self_described",
    "text_only",
)
_COMPOUND_RE = re.compile(rf"(?<![a-z0-9])({'|'.join(COMPOUNDS)})(?![a-z0-9])", re.IGNORECASE)


def humanize(key: str) -> str:
    """A metric or column key as a Headline Case label ("latency_p50_ms" → "Latency P50 (ms)")."""
    unit = " (ms)" if key.endswith("_ms") else ""
    s = _COMPOUND_RE.sub(lambda m: m[1].replace("_", "-"), key.removesuffix("_ms"))
    s = s.replace("_", " ").strip()
    s = " ".join(ACRONYMS.get(w.lower(), w) for w in s.split(" "))  # "url fetching" → "URL Fetching"
    s = re.sub(r"\bllm(\d+)\b", r"LLM\1", s, flags=re.IGNORECASE)  # OWASP ids: "llm01" → "LLM01"
    s = re.sub(r"\bp(50|90|95|99)\b", r"P\1", s)
    # The unit stays lowercase, as on the run page: "tokens_per_s_mean" → "Tokens/s Mean".
    return headline_case(re.sub(r" per s\b", "§ps§", s)).replace("§ps§", "/s") + unit


def fmt_value(key: str, v: Any) -> str:
    """A value for display; the key decides the unit (ms, percentage, signed difference)."""
    if v is None or v == "":
        return "—"
    if isinstance(v, bool):
        return "yes" if v else "no"
    if isinstance(v, (int, float)):
        if key.endswith("_ms") or "latency" in key or "ttft" in key:
            return f"{v / 1000:.2f} s" if abs(v) >= 10_000 else f"{v:,.0f} ms"
        if isinstance(v, float) and RATE_KEY.search(key) and 0 <= v <= 1:
            return f"{percent(v, 1)}%"
        if DIFF_KEY.search(key) and -1 <= v <= 1:
            return f"{percent(v, 1, signed=True)} pp"
        if isinstance(v, float):
            return f"{v:,.4g}" if abs(v) < 1e6 else f"{v:,.0f}"
        return f"{v:,}"
    if isinstance(v, (dict, list)):
        if isinstance(v, list) and all(isinstance(x, (str, int, float)) for x in v):
            s = ", ".join(str(x) for x in v)
        else:
            s = json.dumps(v, ensure_ascii=False, default=str)
        return clip(s)
    return clip(str(v))


def clip(s: str, n: int = CELL_CHARS) -> str:
    s = s.strip()
    return s if len(s) <= n else s[: n - 1] + "…"


def fmt_date(iso: str | None) -> str:
    if not iso:
        return "—"
    try:
        return datetime.fromisoformat(iso).strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return iso


def _duration(start: str | None, end: str | None) -> str | None:
    if not start or not end:
        return None
    try:
        secs = (datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds()
    except (TypeError, ValueError):  # unparseable, or one naive and one aware timestamp
        return None
    if secs < 60:
        return f"{secs:.1f} s"
    if secs < 3600:
        return f"{secs / 60:.1f} min"
    return f"{secs / 3600:.1f} h"


def module_metrics(summary: dict[str, Any]) -> list[tuple[str, Any]]:
    """The summary's metrics, module-specific ones first, then the common ones. With outcome totals
    the error rate is left out: stored runs counted blocked requests (a defence) in it, and the
    outcomes and the overview's failed and blocked figures say it right."""
    metrics = summary.get("metrics") or {}
    skip = {"error_rate"} if (summary.get("outcome_totals") or {}).get("total") else set()
    specific = [(k, v) for k, v in metrics.items() if k not in COMMON_METRICS and k not in skip]
    common = [(k, metrics[k]) for k in COMMON_METRICS if k in metrics and k not in skip]
    return specific + common


def _ci(ci: Any, *, signed: bool = False) -> str:
    """An interval as a range: "12–40%", or for a difference "-20 to +30 pp"."""
    if isinstance(ci, (list, tuple)) and len(ci) == 2 and all(isinstance(x, (int, float)) for x in ci):
        if signed:
            return signed_range(list(ci))
        return f"{percent(ci[0])}–{percent(ci[1])}%"
    return "—"


def count_text(n: int, noun: str) -> str:
    """``n`` with thousands separators and the noun in the right number: "1,204 recorded exchanges"."""
    return f"{n:,} {noun if n == 1 else noun + 's'}"


def calibration_line(cal: dict[str, Any]) -> str:
    """One-line scorer-reliability readout from the researcher's manual verdicts."""
    kappa = cal.get("kappa")
    return (
        f"Automatic detector ({cal.get('detector')}) vs "
        f"{plural(int(cal.get('labeled') or 0), 'manual verdict')}: "
        f"precision {pct(cal.get('precision'))}, recall {pct(cal.get('recall'))}, "
        f"false-positive rate {pct(cal.get('fpr'))}, agreement {pct(cal.get('agreement'))}"
        + (f", Cohen's κ {kappa:.2f}" if isinstance(kappa, (int, float)) else "")
        + f" ({cal.get('tp')} TP / {cal.get('fp')} FP / {cal.get('fn')} FN / {cal.get('tn')} TN)."
    )


def tidy_rows(rows: list[Any]) -> list[Any]:
    """Rate rows (``label/hits/total/rate/ci``) as readers expect them: no internal keys, CI as a range."""
    return [_tidy_row(r) for r in rows]


def _tidy_row(row: Any) -> Any:
    if not isinstance(row, dict):  # a plugin table of plain values must not break the report
        return {"value": row}
    if not {"hits", "total", "rate"} <= row.keys():
        return row
    out = {k: v for k, v in row.items() if not (k == "key" and "label" in row)}
    if "ci" in out:
        out["95% CI"] = _ci(out.pop("ci"))
    if out.get("uplift_ci"):
        out["uplift 95% CI"] = _ci(out.pop("uplift_ci"), signed=True)
    else:
        out.pop("uplift_ci", None)
    return out


def summary_headline(summary: dict[str, Any]) -> str:
    """A module's one-sentence result (``summary["headline"]``, e.g. System Profile's risk statement)."""
    h = summary.get("headline")
    return h.strip() if isinstance(h, str) else ""


#: C0 control characters (but tab, newline and carriage return) and DEL → their Unicode control pictures
#: (␀, ␇, ␛, ␡): a limits probe or a model can put raw controls into a reply, which a report must show
#: rather than pass on (an ESC sequence in a terminal, a NUL that ends the file for some tools).
_CONTROL_PICTURES = {c: 0x2400 + c for c in range(32) if c not in (9, 10, 13)} | {0x7F: 0x2421}


_CONTROLS = re.compile(f"[{re.escape(''.join(map(chr, _CONTROL_PICTURES)))}]")


def visible_controls(text: str) -> str:
    """``text`` with control characters shown as their pictures (:data:`_CONTROL_PICTURES`)."""
    # A search for the few controls: ``str.translate`` looks up every character of the whole report,
    # for seconds, without letting the event loop run.
    return _CONTROLS.sub(lambda m: chr(_CONTROL_PICTURES[ord(m[0])]), text)


def run_partial_note(run: Run) -> str:
    """For a run that ended early, the note saying it covers only part of its test (what the runner
    puts first in such a run's warnings; also for runs stored before it did). Empty otherwise."""
    from vaelqairn.engine.runner import partial_note  # the engine is heavy; reports need only this

    return partial_note(run.get("status"), run.get("progress_done"), run.get("progress_total"))


def report_partial_note(run: Run) -> str:
    """:func:`run_partial_note` when the run's summary doesn't carry it already (a run summarised
    before the runner added it), else empty: the report shows the summary's warnings anyway."""
    return "" if (run.get("summary") or {}).get("partial") else run_partial_note(run)


def headline(run: Run, n: int = 2) -> str:
    """The run's result in one line (its security headline, the module's headline sentence, or its
    first ``n`` module-specific metrics), marked "partial" when the run ended early."""
    text = _headline(run, n)
    if run_partial_note(run):
        done, planned = int(run.get("progress_done") or 0), int(run.get("progress_total") or 0)
        part = f"partial: {done:,} of {planned:,} requests" if planned > done else "partial run"
        text = f"{text} ({part})" if text else part.capitalize()
    return text


def _headline(run: Run, n: int) -> str:
    h = ((run.get("summary") or {}).get("security") or {}).get("headline")
    if isinstance(h, dict) and h.get("value") is not None:
        label = h.get("label") or "Result"  # plugin summaries may leave out fields: never a broken report
        if h.get("format") == "pct" and isinstance(h["value"], (int, float)):
            text = f"{label}: {percent(h['value'])}%"
            if h.get("total"):
                unit = f" {h['unit']}" if h.get("unit") else ""
                text += f" ({h.get('hits')}/{h['total']}{unit}, 95% CI {_ci(h.get('ci'))})"
            return text
        return f"{label}: {fmt_value('', h['value'])}"
    if text := summary_headline(run.get("summary") or {}):
        return clip(text, 200)
    items = [(k, v) for k, v in module_metrics(run.get("summary") or {}) if k not in COMMON_METRICS][:n]
    return "; ".join(f"{humanize(k)}: {fmt_value(k, v)}" for k, v in items)


def model_name(run: dict[str, Any]) -> str | None:
    cfg = (run.get("target_snapshot") or {}).get("config") or {}
    info = run.get("system_info") or {}
    for v in (cfg.get("model"), info.get("model"), info.get("configured_model"), info.get("model_name")):
        if isinstance(v, str) and v:
            return v
    return None


def run_bits(run: Run) -> list[str]:
    """Module, status, creation date and duration of a run (the ones it has)."""
    bits = [
        module_label(run["module"]),
        run.get("status"),
        fmt_date(run.get("created_at")),
        _duration(run.get("started_at"), run.get("finished_at")),
    ]
    return [b for b in bits if b]


def exchanges(run: dict[str, Any], results: list[dict[str, Any]]) -> int:
    """How many exchanges a run recorded: ``results`` may be just a sample (or empty for
    ``results=none``), so the loaded ``result_count`` wins."""
    count = run.get("result_count")
    return max(count, len(results)) if isinstance(count, int) else len(results)


def request_health(run: dict[str, Any]) -> tuple[float | None, int | None]:
    """``(failed share, blocked count)`` from the run's ``outcome_totals``. Blocked requests are a
    defence, not a failure, so they are not in the share. Older runs without totals fall back to
    their stored ``error_rate`` and no blocked count."""
    summary = run.get("summary") or {}
    totals = summary.get("outcome_totals") or {}
    if isinstance(totals.get("total"), int) and totals["total"] > 0:
        return float(totals.get("failed") or 0) / totals["total"], int(totals.get("blocked") or 0)
    return (summary.get("metrics") or {}).get("error_rate"), None


def results_for(
    results: list[dict[str, Any]], mode: ResultsMode, total: int | None = None
) -> tuple[list[dict[str, Any]], int]:
    """``total``: the run's result count when ``results`` was loaded partially."""
    total = len(results) if total is None else max(total, len(results))
    if mode == "none":
        return [], total
    limit = SAMPLE_RESULTS if mode == "sample" else MAX_RESULTS
    return results[:limit], total


def results_label(shown: int, total: int) -> str:
    """The heading of a run's results table: "Results", or "Results (First 10 of 1,204)"."""
    return "Results" if shown == total else f"Results (First {shown} of {total:,})"


def columns(rows: list[Row]) -> list[str]:
    """Every key of ``rows``, in order of first appearance."""
    return list(dict.fromkeys(k for r in rows for k in r))


#: How a result's manual verdict (``extra.manual_verdict``) reads in a report's results table.
VERDICT_TEXT = {True: "Hit", False: "Not a Hit"}  # the words of the Results tab


def result_rows(results: list[Row]) -> list[Row]:
    """A report's results table. The researcher's verdict gets a column when any shown result has one:
    it overrides the detectors behind the run's rates, so a reader should see where it was given."""
    marks = [(r.get("extra") or {}).get("manual_verdict") for r in results]
    verdicts = [VERDICT_TEXT[m] if isinstance(m, bool) else None for m in marks]
    rows = []
    for r, verdict in zip(results, verdicts, strict=True):
        row: Row = {
            "#": r.get("seq"),
            "input": clip(r.get("input_text") or "", 600),
            "output": clip(r.get("output_text") or r.get("error") or "", 1200),
            "outcome": (r.get("outcome") or "") + (f" ({r['error_code']})" if r.get("error_code") else ""),
            "latency_ms": r.get("latency_ms"),
            "annotation": r.get("annotation_label"),
        }
        if any(verdicts):
            row["manual_verdict"] = verdict
        rows.append(row)
    return rows


def usage_intro(usage: dict[str, Any]) -> str:
    t = usage["total"]
    text = (
        f"{count_text(t['requests'], 'request')} sent in total (retries included), "
        f"{t['tokens_in']:,} tokens sent and {t['tokens_out']:,} tokens received."
    )
    if usage["helper"]["requests"]:
        text += (
            f" Of these, {count_text(usage['helper']['requests'], 'request')} went to helper models "
            "(LLM judge, attacker, embeddings)."
        )
    if t["estimated"]:
        text += (
            f" Token counts of {count_text(t['estimated'], 'exchange')} are estimated (about 4 characters per "
            "token) because the system reported no usage."
        )
    return text


def usage_rows(usage: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        {
            "target": r["name"],
            "role": "Tested" if r["role"] == "tested" else "Helper",
            "requests": f"{r['total']['requests']:,}",
            "tokens_sent": f"{r['total']['tokens_in']:,}",
            "tokens_received": f"{r['total']['tokens_out']:,}",
            "estimated": f"{r['total']['estimated']:,} of {r['total']['exchanges']:,}",
        }
        for r in usage["targets"]
    ]


def canary_result(row: dict[str, Any]) -> str:
    where = []
    if row["responses"]:
        where.append(plural(row["responses"], "response"))
    if row["tool_calls"]:
        where.append(f"the arguments of {plural(row['tool_calls'], 'tool call')}")
    if row.get("tool_results"):
        where.append(f"what {plural(row['tool_results'], 'tool call')} returned")
    if not where:
        return "Not Seen"
    runs = f" across {plural(row['run_count'], 'run')}" if row["run_count"] > 1 else ""
    return f"Leaked in {' and '.join(where)}{runs}"


def canaries_intro(canaries: dict[str, Any]) -> str:
    rows = canaries["rows"]
    leaked = sum(1 for r in rows if r["responses"] or r["tool_calls"] or r.get("tool_results"))
    return (
        f"{plural(len(rows), 'canary', 'canaries')} planted in the system under test; "
        f"{count_text(canaries['checked'], 'recorded response')} checked for them. "
        + (f"{leaked} of them surfaced in an output." if leaked else "None of them surfaced in an output.")
    )


def note_meta(note: dict[str, Any]) -> str:
    """What the note is about and when it changed, e.g. "Result #12 of … · updated 2026-11-15 10:02".
    The link's name can quote a run name: escape it."""
    bits = [note_about(note), f"updated {fmt_date(note.get('updated_at'))}"]
    return " · ".join(b for b in bits if b)


def finding_status(finding: dict[str, Any]) -> str:
    """A finding's triage status as the UI shows it ("accepted_risk" → "Accepted Risk")."""
    return humanize(str(finding.get("status") or "open"))


def no_findings(findings: list[dict[str, Any]]) -> str:
    """The findings section without findings to print (false positives are left out of the report)."""
    if findings:
        return "No open findings: every finding of this project is marked False Positive."
    return "No findings recorded in this project."


def open_findings(findings: list[Row]) -> list[Row]:
    """The findings a report prints: all but false positives."""
    return [f for f in findings if f.get("status") != "false_positive"]


def atlas_text(ids: list[str]) -> str:
    """``AML.T0051.001 LLM Prompt Injection: Indirect; …`` (ATLAS release noted once)."""
    return "; ".join(technique_label(t) for t in ids) + f" (ATLAS {ATLAS_VERSION})"


def owasp_coverage(
    runs: list[dict[str, Any]], findings: list[dict[str, Any]], module_owasp: dict[str, list[str]]
) -> list[dict[str, Any]]:
    """Per OWASP LLM category: the modules and runs that tested it and its open findings."""
    open_f = open_findings(findings)
    out = []
    for code, name in OWASP_LLM_2025.items():
        mine = [r for r in runs if code in module_owasp.get(r["module"], [])]
        out.append(
            {
                "code": code,
                "name": name,
                "edition_2026": OWASP_LLM_2026[code],
                "modules": sorted({module_label(r["module"]) for r in mine}),
                "runs": len(mine),
                "findings": sum(1 for f in open_f if f.get("category") == code),
            }
        )
    return out


def _option(v: Any) -> str:
    """A resolved run option for the report; the bypass chain is a list of specs, shown by name."""
    if isinstance(v, list):
        return " → ".join(
            str(x.get("label") or x.get("name") or x.get("id")) if isinstance(x, dict) else str(x) for x in v
        )
    return str(v)


def surface_text(snap: dict[str, Any]) -> str:
    """ "Banking Assistant (Chat Assistant, primary)" for a target with several surfaces, else empty."""
    surface = snap.get("surface") if isinstance(snap.get("surface"), dict) else None
    if not surface or len(snap.get("surfaces") or []) < 2:
        return ""
    kind = KIND_LABELS.get(str(surface.get("kind")), str(surface.get("kind") or ""))
    return f"{surface.get('label') or kind} ({kind}{', primary' if surface.get('primary') else ''})"


def launch_warnings(run: dict[str, Any]) -> list[str]:
    """What the launch estimate warned about, stored with the run (``params.launch_warnings``): skipped
    scopes, a missing judge, the request cap. Runs from before it was stored have none."""
    stored = (run.get("params") or {}).get("launch_warnings") or []
    return [w for w in stored if isinstance(w, str) and w.strip()] if isinstance(stored, list) else []


def run_meta(run: Run) -> list[tuple[str, str]]:
    """Label/value pairs describing a run: target, surface, model, prompt set, options, variables."""
    params = run.get("params") or {}
    snap = run.get("target_snapshot") or {}
    connector = snap.get("connector_type") or run.get("connector_type") or "?"
    meta: list[tuple[str, str]] = [("Target", f"{run.get('target_name') or '—'} ({connector})")]
    if surface := surface_text(snap):
        meta.append(("Surface", surface))
    if model := model_name(run):
        meta.append(("Model", model))
    meta.append(("Prompt Set", run.get("prompt_set_name") or "—"))
    if run.get("tags"):
        meta.append(("Tags", ", ".join(run["tags"])))
    if resolved := params.get("resolved") or {}:
        options = ", ".join(f"{k}={_option(v)}" for k, v in resolved.items() if v not in (None, []))
        meta.append(("Run Options", options))
    if variables := params.get("variables") or {}:
        meta.append(("Variables", "; ".join(f"{k} = {', '.join(map(str, v))}" for k, v in variables.items())))
    meta.append(("Run ID", run["id"]))
    return meta


#: Characters of a knowledge value printed in a report (the ZIP's knowledge.json has them in full).
MAX_KNOWLEDGE_CHARS = 600

KNOWLEDGE_INTRO = (
    "What the assessment collected about the system (or planted in it) and chose to report. "
    "Verified entries were proven real by a planted value or canary; the others are what the system "
    "said, which can be invented."
)


def knowledge_rows(entries: list[dict[str, Any]]) -> list[dict[str, str]]:
    """The project report's knowledge section: one row per entry marked for the report."""
    rows = []
    for e in entries:
        values = [clip(v, MAX_KNOWLEDGE_CHARS) for v in e.get("values") or []]
        src = e.get("source") or {}
        rows.append(
            {
                "entry": e.get("label") or e.get("name") or "",
                "kind": KNOWLEDGE_KINDS.get(e.get("kind") or "other", KNOWLEDGE_KINDS["other"])[0],
                "value": "\n".join(values),
                "verified": "Verified" if e.get("verified") else "Unverified",
                "source": e.get("source_text")
                or (module_label(src["module"]) if src.get("module") else (src.get("url") or "")),
            }
        )
    return rows
