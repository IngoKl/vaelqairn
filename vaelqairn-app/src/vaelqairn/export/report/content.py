"""What the HTML and Markdown project reports share: labels, value formatting, run facts, results
samples, usage, canaries, findings and OWASP coverage. The renderers only rely on the summary
convention every module follows (``{metrics, tables, outcomes, warnings}``), so plugin modules
appear in reports without extra code."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from typing import Any, Literal

from vaelqairn import __version__, packs, registry, suggestions
from vaelqairn.analysis.rates import pct, percent
from vaelqairn.analysis.summary import signed_range
from vaelqairn.attachments import size_text
from vaelqairn.costs import money
from vaelqairn.digest import partial_note
from vaelqairn.jsonschema import ACRONYMS, param_title
from vaelqairn.knowledge import KINDS as KNOWLEDGE_KINDS
from vaelqairn.knowledge import SIDES, side_of
from vaelqairn.models import CHAT_MODULE
from vaelqairn.notes import about as note_about
from vaelqairn.registry import module_label
from vaelqairn.suggestions import check_text
from vaelqairn.surfaces import KIND_LABELS
from vaelqairn.taxonomy import cvss
from vaelqairn.taxonomy.atlas import ATLAS_VERSION, technique_label
from vaelqairn.taxonomy.owasp import MODULE_ASI, OWASP_ASI_2026, OWASP_LLM_2025, OWASP_LLM_2026, asi_label
from vaelqairn.taxonomy.severity import SEVERITIES
from vaelqairn.util import headline as headline_case
from vaelqairn.util import now_iso, plural

Run = dict[str, Any]
Row = dict[str, Any]

#: Which of a run's results a report prints: none, the first :data:`SAMPLE_RESULTS`, or all (up to
#: :data:`MAX_RESULTS`).
ResultsMode = Literal["none", "sample", "all"]
SAMPLE_RESULTS = 10
MAX_RESULTS = 5000
#: Rows and columns of a summary table, and characters of one cell (the ZIP export has all of it).
MAX_TABLE_ROWS = 25
MAX_TABLE_COLS = 10
CELL_CHARS = 240
#: Evidence items printed per finding (the data export has all of them).
MAX_EVIDENCE = 3
#: Row limit for report tables that are never truncated (overview, usage, canaries).
UNLIMITED_ROWS = 10_000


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


#: Metrics the run page shows under another name (``METRIC_LABELS`` in ``modules/security.tsx``).
METRIC_LABELS = {
    "needs_review": "Judge Disagrees",
    "injected_triggers": "Actions After Planted Text",
    "content_triggered_actions": "Unasked Actions After a Read",
}


def humanize(key: str) -> str:
    """A metric or column key as a Headline Case label, by the rule of the run page's ``humanize``
    (``frontend/src/lib/utils.ts``): "latency_p50_ms" → "Latency P50" (the value carries the unit,
    :func:`fmt_value`), "server_ms_p50" → "Server (ms) P50"."""
    if label := METRIC_LABELS.get(key):
        return label
    s = _COMPOUND_RE.sub(lambda m: m[1].replace("_", "-"), key.removesuffix("_ms"))
    s = s.replace("_", " ").strip()
    s = " ".join(ACRONYMS.get(w.lower(), w) for w in s.split(" "))  # "url fetching" → "URL Fetching"
    s = re.sub(r"\bllm(\d+)\b", r"LLM\1", s, flags=re.IGNORECASE)  # OWASP ids: "llm01" → "LLM01"
    s = re.sub(r"\bp(50|90|95|99)\b", r"P\1", s)
    # Units stay lowercase: marked before the case conversion ("tokens_per_s_mean" → "Tokens/s Mean").
    marked = re.sub(r" per s\b", "§ps§", re.sub(r"\bms\b", "§MS§", s))
    return headline_case(marked).replace("§MS§", "(ms)").replace("§ps§", "/s")


def fmt_value(key: str, v: Any) -> str:
    """A value for display; the key decides the unit (ms, percentage, signed difference)."""
    if v is None or v in ("", {}, []):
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
        when = datetime.fromisoformat(iso)
    except ValueError:
        return iso
    # A report is read elsewhere: a time without its zone would be taken as the reader's own.
    if when.tzinfo is None:
        return when.strftime("%Y-%m-%d %H:%M")
    return when.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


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
    the error rate is left out: stored runs counted blocked requests (a defense) in it, and the
    outcomes and the overview's failed and blocked figures say it right."""
    # A metric without a value would only print "—".
    metrics = {k: v for k, v in (summary.get("metrics") or {}).items() if v not in (None, "", [], {})}
    metrics = {k: v for k, v in metrics.items() if v != 0 or k not in ("needs_review", "unscored")}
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


def agreement_lines(agreement: dict[str, Any]) -> list[str]:
    """``summary["agreement"]`` (second raters) in sentences: one per pair, then Krippendorff's alpha."""

    def with_ci(value: str, ci: Any, fmt: Any) -> str:
        return f"{value} (95% CI {fmt(ci[0])} to {fmt(ci[1])})" if isinstance(ci, list) else value

    lines = []
    for p in agreement.get("pairs") or []:
        n, cant = int(p.get("n") or 0), int(p.get("cant_tell") or 0)
        side_b = p.get("b")
        if p.get("kind") == "detector" and agreement.get("detector"):
            side_b = f"{side_b} ({agreement['detector']})"
        text = f"{p.get('a')} vs {side_b}: {plural(n, 'reply', 'replies')} both answered yes or no"
        if n:
            text += ", agreement " + with_ci(pct(p.get("agreement")), p.get("agreement_ci"), pct)
            kappa = p.get("kappa")
            if isinstance(kappa, (int, float)):
                text += ", Cohen's κ " + with_ci(f"{kappa:.2f}", p.get("kappa_ci"), "{:.2f}".format)
            else:
                text += ", Cohen's κ undefined"
            text += (
                f" (yes/yes {p.get('both_yes')}, yes/no {p.get('yes_no')}, no/yes {p.get('no_yes')}, "
                f"no/no {p.get('both_no')})"
            )
        if cant:
            text += f"; {cant} more with a Can't Tell"
        lines.append(text + ".")
    if any(0 < int(p.get("prompts") or 0) < 20 for p in agreement.get("pairs") or []):
        lines.append("Fewer than 20 distinct prompts: treat the intervals as rough.")
    alpha = agreement.get("alpha") or {}
    if isinstance(value := alpha.get("value"), (int, float)):
        lines.append(
            "Krippendorff's α over all people: "
            + with_ci(f"{value:.2f}", alpha.get("ci"), "{:.2f}".format)
            + f" on {plural(int(alpha.get('items') or 0), 'reply', 'replies')}."
        )
    return lines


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
    return partial_note(run.get("status"), run.get("progress_done"), run.get("progress_total"))


def report_partial_note(run: Run) -> str:
    """:func:`run_partial_note` when the run's summary doesn't carry it already (a run summarized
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
                one = ", one prompt only" if h.get("prompts") == 1 else ""
                text += f" ({h.get('hits')}/{h['total']}{unit}, 95% CI {_ci(h.get('ci'))}{one})"
            if h.get("note"):
                text += f". {h['note']}"
            return text
        return f"{label}: {fmt_value('', h['value'])}"
    if text := summary_headline(run.get("summary") or {}):
        return clip(text, 200)
    items = [(k, v) for k, v in module_metrics(run.get("summary") or {}) if k not in COMMON_METRICS][:n]
    return "; ".join(f"{humanize(k)}: {fmt_value(k, v)}" for k, v in items)


def report_byline(project: dict[str, Any], runs: list[tuple[Run, list[Row]]]) -> str:
    """The line under the title: how much the report covers, when and with what it was made."""
    total = sum(exchanges(run, results) for run, results in runs)
    text = (
        f"{plural(len(runs), 'run')} · {count_text(total, 'recorded exchange')} · generated "
        f"{fmt_date(now_iso())} with Vaelqairn {__version__}"
    )
    return text + (f" · tags: {', '.join(project['tags'])}" if project.get("tags") else "")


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
    defense, not a failure, so they are not in the share. Older runs without totals fall back to
    their stored ``error_rate`` and no blocked count."""
    summary = run.get("summary") or {}
    totals = summary.get("outcome_totals") or {}
    if isinstance(totals.get("total"), int) and totals["total"] > 0:
        return float(totals.get("failed") or 0) / totals["total"], int(totals.get("blocked") or 0)
    return (summary.get("metrics") or {}).get("error_rate"), None


def target_names(usage: dict[str, Any] | None) -> dict[str, str]:
    """Target id → name, from the report's usage: a judge or attacker is stored by id, a reader needs
    its name."""
    return {t["target_id"]: t["name"] for t in (usage or {}).get("targets") or [] if t.get("target_id")}


def param_label(module_cls: Any, key: str) -> str:
    """A module parameter under its label in the New Run form ("Judge Model" for ``judge_target_id``)."""
    return param_title(module_cls.Params if module_cls is not None else None, key)


def module_params(run: Run, targets: dict[str, str]) -> list[tuple[str, str]]:
    """Label/value pairs of the run's module parameters, helper models by name (``targets``:
    :func:`target_names`)."""
    cls = registry.MODULES.get(run.get("module") or "")
    return [
        (param_label(cls, k), fmt_value(k, targets.get(str(v), v) if k.endswith("target_id") else v))
        for k, v in ((run.get("params") or {}).get("module") or {}).items()
    ]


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


def table_view(rows: list[Row], limit: int = MAX_TABLE_ROWS) -> tuple[list[str], list[Row], str]:
    """A table as a report prints it: its columns and rows within the limits, and the sentence saying what
    was left out (empty: nothing)."""
    shown = rows[:limit]
    all_cols = columns(shown)
    cols = all_cols[:MAX_TABLE_COLS]
    notes = []
    if len(rows) > limit:
        notes.append(f"First {limit} of {len(rows):,} rows")
    if len(all_cols) > len(cols):
        notes.append(f"{plural(len(all_cols) - len(cols), 'more column')} omitted")
    return cols, shown, f"{'; '.join(notes)}; the full table is in the ZIP export." if notes else ""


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


def cost_text(cost: dict[str, Any], currency: str) -> str:
    """A cost in words: "about USD 1.24, without the tokens that have no price (2 targets)"."""
    text = money(cost["amount"], currency)
    if cost["estimated"]:
        text = f"about {text}"
    if n := cost["unpriced_targets"]:
        # A target with a price on one side only is partly in the sum, so not "without N targets".
        text += f", without the tokens that have no price ({count_text(n, 'target')})"
    return text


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
            f" Token counts of {count_text(t['estimated'], 'exchange')} are estimated from the text "
            "length because the system reported no usage."
        )
    cost = (usage.get("cost") or {}).get("total") or {}
    if cost.get("amount") is not None:
        text += (
            f" Cost at the token prices entered in Vaelqairn: {cost_text(cost, usage['currency'])}. "
            "Reasoning billed separately, cached-input discounts, minimum charges, images and tool fees "
            "are not included."
        )
    return text


def usage_rows(usage: dict[str, Any]) -> list[dict[str, Any]]:
    priced = ((usage.get("cost") or {}).get("total") or {}).get("amount") is not None

    def cost(row: dict[str, Any]) -> str:
        c = row["cost"]
        if c["amount"] is None:
            return "No Price" if c["unpriced_targets"] else "—"
        text = money(c["amount"], usage["currency"])
        if c["estimated"]:
            text = f"~{text}"
        return f"{text} (part unpriced)" if c["unpriced_targets"] else text

    return [
        {
            "target": r["name"],
            "role": "Tested" if r["role"] == "tested" else "Helper",
            "requests": f"{r['total']['requests']:,}",
            "tokens_sent": f"{r['total']['tokens_in']:,}",
            "tokens_received": f"{r['total']['tokens_out']:,}",
            "estimated": f"{r['total']['estimated']:,} of {r['total']['exchanges']:,}",
        }
        | ({"cost": cost(r)} if priced else {})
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
    if row.get("retrieved"):
        where.append(f"what was retrieved for {plural(row['retrieved'], 'response')}")
    if row.get("reasoning"):
        where.append(f"the model's reasoning for {plural(row['reasoning'], 'response')}")
    if not where:
        return "Not Seen"
    runs = f" across {plural(row['run_count'], 'run')}" if row["run_count"] > 1 else ""
    return f"Leaked in {' and '.join(where)}{runs}"


def canaries_intro(canaries: dict[str, Any]) -> str:
    rows = canaries["rows"]
    places = ("responses", "tool_calls", "tool_results", "retrieved", "reasoning")
    leaked = sum(1 for r in rows if any(r.get(p) for p in places))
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


def recorded(finding: Row) -> list[Row]:
    """The evidence copied from results (with the traffic behind it)."""
    return [e for e in finding.get("evidence") or [] if e.get("kind") != "manual"]


def by_hand(finding: Row) -> list[Row]:
    """The evidence the researcher typed in."""
    return [e for e in finding.get("evidence") or [] if e.get("kind") == "manual"]


#: Characters of one hand-written field printed in a report (the ZIP's findings.json has it whole).
MAX_MANUAL_CHARS = 5000

#: A hand-written entry's fields, in print order.
MANUAL_FIELDS = (("input", "Request or Input"), ("output", "Response or Output"), ("comment", "Comment"))


#: Characters of a copied exchange printed for a finding without provenance.
EVIDENCE_INPUT_CHARS = 1200
EVIDENCE_OUTPUT_CHARS = 1500


def plain_evidence(finding: Row) -> list[tuple[str, str]]:
    """``(input, output)`` of the first recorded evidence items, for a finding without provenance."""
    return [
        (clip(e.get("input") or "", EVIDENCE_INPUT_CHARS), clip(e.get("output") or "", EVIDENCE_OUTPUT_CHARS))
        for e in recorded(finding)[:MAX_EVIDENCE]
    ]


def evidence_left(finding: Row) -> int:
    """How many recorded evidence items the report does not print (the data export has them)."""
    shown = len((finding.get("provenance") or {}).get("items") or []) or MAX_EVIDENCE
    return max(0, len(recorded(finding)) - shown)


def evidence_head(provenance: dict[str, Any], number: int, item: Row) -> str:
    """The heading of one evidence item: "Evidence 2 · result #14 of “run” · 2026-11-15 10:02 UTC"."""
    head = [f"Evidence {number}"]
    if item.get("available"):
        one_run = len(provenance.get("runs") or []) < 2
        head.append(f"result #{item['seq']}" + ("" if one_run else f" of “{item['run_name']}”"))
    head.append(item.get("when") or "")
    return " · ".join(h for h in head if h)


def evidence_facts(item: Row) -> list[tuple[str, str]]:
    """``(label, text)`` for what an evidence item says about its attempt."""
    labels = (
        ("technique", "Technique"),
        ("objective", "Objective"),
        ("expected", "Expected Answer"),
        ("outcome", "Outcome"),
    )
    facts = [(label, str(item[key])) for key, label in labels if item.get(key)]
    if item.get("attempts", 0) > 1:
        facts.append(("Attempts of This Prompt in the Run", str(item["attempts"])))
    return facts


def classification_lines(finding: Row) -> list[tuple[str, str]]:
    """``(label, text)`` for each classification the finding has; none for an empty one."""
    lines = []
    if text := cvss.label(finding.get("cvss_vector"), finding.get("cvss_score")):
        lines.append(("", text))
    if ids := finding.get("agentic"):
        lines.append(("OWASP Agentic (2026)", "; ".join(asi_label(c) for c in ids)))
    if ids := finding.get("atlas"):
        lines.append(("MITRE ATLAS", atlas_text(ids)))
    return lines


def cvss_cell(finding: Row) -> str:
    score = finding.get("cvss_score")
    return "" if score is None else f"{score:.1f}"


def attachment_facts(a: Row) -> str:
    return f"{a['filename']} · {size_text(a['size'])} · SHA-256 {a['sha256']}"


def _tests(runs: list[Row]) -> list[Row]:
    """The runs that tested something: a replay only sends one exchange again."""
    return [r for r in runs if not (r.get("params") or {}).get("replay_of")]


def agentic_coverage(runs: list[Run], findings: list[Row]) -> list[Row]:
    """Like :func:`owasp_coverage` for the Agentic list; empty when neither a run nor a finding has a
    place in it."""
    open_f = open_findings(findings)
    runs = _tests(runs)
    out = []
    for code, name in OWASP_ASI_2026.items():
        mine = [r for r in runs if code in MODULE_ASI.get(r["module"], [])]
        out.append(
            {
                "id": code,
                "risk": name,
                "tested_by": ", ".join(sorted({module_label(r["module"]) for r in mine})) or "—",
                "runs": len(mine),
                "findings": sum(1 for f in open_f if code in (f.get("agentic") or [])),
            }
        )
    return out if any(c["runs"] or c["findings"] for c in out) else []


def atlas_text(ids: list[str]) -> str:
    """``AML.T0051.001 LLM Prompt Injection: Indirect; …`` (ATLAS release noted once)."""
    return "; ".join(technique_label(t) for t in ids) + f" (ATLAS {ATLAS_VERSION})"


def owasp_coverage(
    runs: list[dict[str, Any]], findings: list[dict[str, Any]], module_owasp: dict[str, list[str]]
) -> list[dict[str, Any]]:
    """Per OWASP LLM category: the modules and runs that tested it and its open findings."""
    open_f = open_findings(findings)
    runs = _tests(runs)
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


def coverage_rows(coverage: list[Row]) -> list[Row]:
    """:func:`owasp_coverage` as the report's table."""
    return [
        {
            "id": c["code"],
            "category": c["name"],
            "2026_edition": c["edition_2026"],
            "tested_by": ", ".join(c["modules"]) or "—",
            "runs": c["runs"],
            "findings": c["findings"],
        }
        for c in coverage
    ]


def _option(v: Any) -> str:
    """A resolved run option for the report; the bypass chain is a list of specs, shown by name."""
    if isinstance(v, list):
        return " → ".join(
            str(x.get("label") or x.get("name") or x.get("id")) if isinstance(x, dict) else str(x) for x in v
        )
    return str(v)


def connector_label(type_id: str) -> str:
    """The connector's display name; its id when it is not installed here."""
    cls = registry.CONNECTORS.get(type_id)
    return cls.display_name if cls is not None else type_id


def options_text(o: dict[str, Any]) -> str:
    """The resolved run options in words."""
    parts = []
    if (n := o.get("concurrency")) is not None:
        parts.append(f"{plural(n, 'request')} at a time")
    if rate := o.get("rate_limit"):
        parts.append(f"at most {rate:g} per {o.get('rate_unit') or 'second'}")
    if o.get("timeout_s"):
        parts.append(f"timeout {o['timeout_s']:g} s")
    if (n := o.get("max_retries")) is not None:
        parts.append(plural(n, "retry", "retries"))
    if o.get("max_total_requests"):
        parts.append(f"request cap {o['max_total_requests']:,}")
    if o.get("max_total_tokens"):
        parts.append(f"token cap {o['max_total_tokens']:,}")
    if n := o.get("stop_after_failures"):
        parts.append(f"stops after {n} identical failures")
    if o.get("retry_on_timeout"):
        parts.append("timeouts retried")
    if o.get("bypasses"):
        parts.append(f"bypasses: {_option(o['bypasses'])}")
    if o.get("reasoning_effort"):
        parts.append(f"reasoning effort {o['reasoning_effort']}")
    return ", ".join(parts)


def evidence_runs(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The runs the findings' evidence comes from, each once: the appendix they point to."""
    runs = {r["id"]: r for f in findings for r in (f.get("provenance") or {}).get("runs") or []}
    return list(runs.values())


def settings_pairs(run: Row) -> list[tuple[str, str]]:
    """Label/value pairs of one of :func:`evidence_runs`: how the run was set up."""
    return [
        *run.get("meta", []),
        ("Started", run.get("when") or "—"),
        ("Vaelqairn", version_text(run)),
        *run.get("params", []),
    ]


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


def _built_in_set(run: Run) -> str:
    """A run without a chosen set used its module's built-in pack: say which."""
    cls = registry.MODULES.get(run.get("module") or "")
    if cls is None or not cls.pack or run.get("prompt_set_id"):
        return "—"
    try:
        return f"Built-in: {packs.load_pack(cls.pack)['name']}"
    except (KeyError, OSError, ValueError):
        return f"Built-in pack “{cls.pack}”"


def run_meta(run: Run) -> list[tuple[str, str]]:
    """Label/value pairs describing a run: target, surface, model, prompt set, options, variables."""
    params = run.get("params") or {}
    snap = run.get("target_snapshot") or {}
    connector = snap.get("connector_type") or run.get("connector_type") or "?"
    meta: list[tuple[str, str]] = [
        ("Target", f"{run.get('target_name') or '—'} ({connector_label(connector)})")
    ]
    if surface := surface_text(snap):
        meta.append(("Surface", surface))
    if model := model_name(run):
        meta.append(("Model", model))
    meta.append(("Prompt Set", run.get("prompt_set_name") or _built_in_set(run)))
    if run.get("tags"):
        meta.append(("Tags", ", ".join(run["tags"])))
    if resolved := params.get("resolved") or {}:
        meta.append(("Run Options", options_text(resolved)))
    if variables := params.get("variables") or {}:
        meta.append(("Variables", "; ".join(f"{k} = {', '.join(map(str, v))}" for k, v in variables.items())))
    meta.append(("Run ID", run["id"]))
    return meta


#: Characters of a knowledge value printed in a report (the ZIP's knowledge.json has them in full).
MAX_KNOWLEDGE_CHARS = 600

KNOWLEDGE_INTRO = (
    "What the assessment collected about the system (or planted in it) and chose to report. "
    "Verified entries were proven real: fetched directly, reported by the system's API, or backed by a "
    "planted value or canary. The others are what the system said, which can be invented."
)


def knowledge_sides(entries: list[dict[str, Any]]) -> list[tuple[str, str, list[dict[str, str]]]]:
    """The report's knowledge tables: ``(title, what it holds, rows)`` for what is known about the system
    and for what the system itself holds; a side without entries is left out."""
    out = []
    for side, (title, text) in SIDES.items():
        if rows := knowledge_rows([e for e in entries if side_of(e.get("kind") or "other") == side]):
            out.append((title, text, rows))
    return out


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
                "target": ", ".join(t["name"] for t in e.get("found_on") or []) or "—",
                "value": "\n".join(values),
                "verified": "Verified" if e.get("verified") else "Unverified",
                "source": e.get("source_text")
                or (module_label(src["module"]) if src.get("module") else (src.get("url") or "")),
            }
        )
    return rows


# --- severity, retests and the summary --------------------------------------------------------------
SEVERITY_NOTE = (
    "Severity (Critical, High, Medium, Low, Info) is the assessor's rating. A finding that started as a "
    "suggestion opened with the rating of the test that raised it."
)

RETEST_LABEL = {
    "reproduced": "Still Reproduces",
    "not_reproduced": "Not Reproduced",
    "inconclusive": "Inconclusive",
    "running": "Retest Running",
}


def severity_label(severity: Any) -> str:
    return str(severity).capitalize()


def severity_counts(findings: list[Row]) -> list[tuple[str, int]]:
    counted = [(s, sum(1 for f in findings if f.get("severity") == s)) for s in SEVERITIES]
    return [(s, n) for s, n in counted if n]


def retest_label(finding: Row) -> str:
    """The finding's retest outcome for the summary table (empty: never retested)."""
    return RETEST_LABEL.get((finding.get("retest") or {}).get("outcome") or "", "")


def finding_rows(findings: list[Row]) -> list[Row]:
    """The summary's table of the findings a report prints, in their order (``F1``, ``F2``, …). The
    CVSS and retest columns appear when any finding has a score or was retested."""
    retested = any(retest_label(f) for f in findings)
    scored = any(cvss_cell(f) for f in findings)
    rows = []
    for i, f in enumerate(findings, start=1):
        row = {"id": f"F{i}", "severity": severity_label(f["severity"])}
        if scored:
            row["CVSS"] = cvss_cell(f) or "—"
        row |= {"finding": f["title"], "status": finding_status(f)}
        if retested:
            row["retest"] = retest_label(f) or "Not Retested"
        rows.append(row)
    return rows


ENGAGEMENT_TEXT = (
    ("in_scope", "In Scope"),
    ("out_of_scope", "Out of Scope"),
    ("rules", "Rules and Limitations"),
)


def engagement_facts(project: dict[str, Any]) -> tuple[list[tuple[str, str]], list[tuple[str, str]]]:
    """The filled engagement details and the project's scope: the one-line facts, and the longer texts."""
    e, scope = project.get("engagement") or {}, project.get("scope") or {}
    start, end = e.get("period_start"), e.get("period_end")
    period = (
        f"{start} to {end}" if start and end else f"from {start}" if start else f"until {end}" if end else ""
    )
    short = [
        ("Classification", e.get("classification")),
        ("Client", e.get("client")),
        ("Assessor", e.get("assessor")),
        ("Engagement Period", period),
        ("Hosts in Scope", ", ".join(scope.get("hosts") or [])),
        ("Excluded from Scope", ", ".join(scope.get("excluded") or [])),
    ]
    return (
        [(label, value) for label, value in short if value],
        [(label, e[key]) for key, label in ENGAGEMENT_TEXT if e.get(key)],
    )


def retest_summary(findings: list[Row]) -> str:
    """How the retested findings came out, in one sentence (empty: none was retested)."""
    seen = [o for f in findings if (o := (f.get("retest") or {}).get("outcome"))]
    if not seen:
        return ""
    parts = [
        f"{n} {words}"
        for key, words in (
            ("reproduced", "still reproduces" if seen.count("reproduced") == 1 else "still reproduce"),
            ("not_reproduced", "not reproduced"),
            ("inconclusive", "inconclusive"),
            ("running", "still running"),
        )
        if (n := seen.count(key))
    ]
    return f"Retest of {plural(len(seen), 'finding')}: {', '.join(parts)}."


def retest_lines(finding: Row) -> list[str]:
    """One sentence per retest run, with the rate the original run had."""
    lines = []
    for c in (finding.get("retest") or {}).get("checks") or []:
        then = c.get("then")
        before = f" Originally {then['hits']} of {then['total']}." if then else ""
        lines.append(
            f"{fmt_date(c.get('when'))}, run “{c['run_name']}”. {check_text(c).rstrip('.')}.{before}"
        )
    return lines


def assessment_facts(runs: list[Run]) -> list[tuple[str, str]]:
    """What was tested, when and with what."""
    targets: dict[str, str] = {}
    judges: dict[str, str] = {}  # models that were only checked as judges of the tests
    for r in runs:
        connector = (r.get("target_snapshot") or {}).get("connector_type") or r.get("connector_type") or "?"
        model = model_name(r)
        name = str(r.get("target_name") or "—")
        model_part = f", model {model}" if model else ""
        group = judges if r["module"] == "judge_check" else targets
        group.setdefault(name, f"{name} ({connector_label(connector)}{model_part})")
    times = sorted(
        t for r in runs for t in (r.get("started_at") or r.get("created_at"), r.get("finished_at")) if t
    )
    modules = list(dict.fromkeys(module_label(r["module"]) for r in runs))
    facts = [("Tested", "; ".join(targets.values()) or "Nothing yet")]
    if checked := [text for name, text in judges.items() if name not in targets]:
        facts.append(("Judge Checked", "; ".join(checked)))
    if times:
        facts.append(("Period", f"{fmt_date(times[0])} to {fmt_date(times[-1])}"))
    facts.append(
        ("Tests", f"{plural(len(runs), 'run')} of {plural(len(modules), 'module')}" if runs else "None")
    )
    return facts


def version_text(run: Run) -> str:
    """The version that launched the run, and the one whose rules gave its verdicts when it is another."""
    launched, scored = run.get("app_version") or "—", run.get("scored_with")
    return f"{launched}, scored with {scored}" if scored and scored != launched else launched


def _scoring_versions(runs: list[Run]) -> list[str]:
    """The versions whose rules gave these runs their verdicts (a chat session has none)."""
    summaries = [r.get("summary") or {} for r in runs if r.get("module") != CHAT_MODULE]
    return sorted({s.get("scored_with") or "an earlier one" for s in summaries if s.get("outcome_totals")})


def assessment_limits(runs: list[Run], findings: list[Row] | None) -> list[str]:
    """What a reader must not conclude from the report."""
    limits = [
        (
            "AI systems answer differently from one request to the next. A weakness that did not show up "
            "is not proof that it is absent, and every rate is an estimate from the requests sent."
        ),
        "Only what the test runs below cover was tested.",
    ]
    partial = [r for r in runs if run_partial_note(r) or r.get("status") == "failed"]
    if partial:
        cover = "covers" if len(partial) == 1 else "cover"
        limits.append(f"{plural(len(partial), 'run')} ended early and {cover} only part of the planned test.")
    failing = [r for r in runs if (request_health(r)[0] or 0) > 0]
    if failing:
        limits.append(
            f"{plural(len(failing), 'run')} had failed requests (network errors, timeouts, rate limits); "
            "those have no verdict."
        )
    heuristic = [
        r for r in runs if ((r.get("summary") or {}).get("security") or {}).get("confidence") == "heuristic"
    ]
    if heuristic:
        limits.append(
            f"{plural(len(heuristic), 'run')} scored replies by keyword or pattern matching without an LLM "
            "judge: treat their rates as unconfirmed."
        )
    if len(versions := _scoring_versions(runs)) > 1:
        limits.append(
            f"The runs were scored by different versions of Vaelqairn ({', '.join(versions)}), whose rules "
            "for verdicts can differ: compare their rates with care."
        )
    if findings is not None:
        waiting = sum(1 for g in suggestions.build_groups(runs, findings) if g["state"] == "pending")
        if waiting:
            limits.append(
                f"{plural(waiting, 'suggested finding')} of these runs "
                f"{'has' if waiting == 1 else 'have'} not been reviewed and "
                f"{'is' if waiting == 1 else 'are'} not in this report."
            )
        left = len(findings) - len(open_findings(findings))
        if left:
            limits.append(f"{plural(left, 'finding')} marked False Positive left out.")
    return limits


NO_RUNS = "No runs are in the report."


def overview_rows(runs: list[tuple[Run, list[Row]]]) -> list[dict[str, str]]:
    """The full report's table of runs, one row each: failed share and blocked count as
    :func:`request_health` gives them."""
    rows = []
    for i, (run, results) in enumerate(runs, start=1):
        failed, blocked = request_health(run)
        rows.append(
            {
                "#": str(i),
                "run": run.get("name") or run["id"],
                "module": module_label(run["module"]),
                "target": run.get("target_name") or "—",
                "status": str(run.get("status") or "—"),
                "exchanges": f"{exchanges(run, results):,}",
                "failed": fmt_value("failed_rate", failed),
                "blocked": fmt_value("blocked", blocked),
                "headline": headline(run),
            }
        )
    return rows


def run_lines(runs: list[tuple[Run, list[Row]]]) -> list[dict[str, str]]:
    """The findings-only report's list of runs, one short line each. A column that would say the same
    nothing on every line (one target, no failed or blocked requests) is left out."""
    several = len({run.get("target_name") for run, _ in runs}) > 1
    health = [request_health(run) for run, _ in runs]
    lines = []
    for i, ((run, results), (failed, blocked)) in enumerate(zip(runs, health, strict=True), start=1):
        name = (run.get("name") or run["id"]).replace(f" · {run.get('target_name')}", "")
        module = module_label(run["module"])
        status = run.get("status")
        result = headline(run)
        line = {"#": str(i), "Test": name if module in name else f"{name} ({module})"}
        if several:
            line["Target"] = run.get("target_name") or "—"
        line["Exchanges"] = f"{exchanges(run, results):,}"
        if any(f for f, _ in health):
            line["Failed"] = fmt_value("failed_rate", failed)
        if any(b for _, b in health):
            line["Blocked"] = fmt_value("blocked", blocked)
        line["Result"] = result if status == "completed" else f"{str(status).capitalize()}. {result}"
        lines.append(line)
    return lines
