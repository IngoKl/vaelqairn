"""The HTML project report: one self-contained page (inline CSS, no scripts). Every value is
escaped: the report quotes attacker-controlled model output."""

from __future__ import annotations

import base64
import html
from typing import Any

from vaelqairn import __version__
from vaelqairn.attachments import IMAGE_TYPES
from vaelqairn.export.report.content import (
    KNOWLEDGE_INTRO,
    MANUAL_FIELDS,
    MAX_EVIDENCE,
    MAX_MANUAL_CHARS,
    MAX_TABLE_COLS,
    MAX_TABLE_ROWS,
    SEVERITY_NOTE,
    ResultsMode,
    Row,
    Run,
    agreement_lines,
    assessment_facts,
    assessment_limits,
    attachment_facts,
    by_hand,
    calibration_line,
    canaries_intro,
    canary_result,
    classification_lines,
    clip,
    columns,
    count_text,
    cvss_cell,
    engagement_facts,
    evidence_runs,
    exchanges,
    finding_status,
    fmt_date,
    fmt_value,
    headline,
    humanize,
    knowledge_rows,
    launch_warnings,
    model_name,
    module_metrics,
    no_findings,
    note_meta,
    open_findings,
    recorded,
    report_partial_note,
    request_health,
    result_rows,
    results_for,
    results_label,
    retest_label,
    retest_lines,
    retest_summary,
    run_bits,
    run_lines,
    run_meta,
    severity_counts,
    severity_label,
    summary_headline,
    tidy_rows,
    usage_intro,
    usage_rows,
    version_text,
    visible_controls,
)
from vaelqairn.export.report.note_html import note_html
from vaelqairn.notes import body_for_report
from vaelqairn.registry import module_label
from vaelqairn.security.owasp import report_label
from vaelqairn.util import now_iso, plural

CSS = """
:root{--fg:#1d1d24;--muted:#626270;--line:#e3e3ea;--soft:#f5f5f9;--accent:#4f46e5;--ok:#15803d;--warn:#a16207;--err:#b91c1c}
*{box-sizing:border-box}
body{margin:0;background:#fff;color:var(--fg);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
main{max-width:1080px;margin:0 auto;padding:40px 24px 64px}
h1{font-size:28px;margin:0 0 4px;letter-spacing:-.01em}
h2{font-size:20px;margin:0 0 4px;letter-spacing:-.01em}
h3{font-size:14px;margin:20px 0 8px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
p{margin:6px 0}
a{color:var(--accent);text-decoration:none}
.muted{color:var(--muted)}
.small{font-size:12px}
.lead{font-size:15px;color:var(--muted);margin-bottom:8px}
.notes{white-space:pre-wrap;background:var(--soft);border:1px solid var(--line);border-radius:8px;padding:12px 14px;margin:12px 0}
.note{background:var(--soft);border:1px solid var(--line);border-radius:8px;padding:8px 14px;margin:12px 0;overflow-wrap:anywhere}
.note p,.note .item span:last-child,.note blockquote{white-space:pre-wrap}.note h4{font-size:15px;margin:18px 0 6px}.note :is(h5,h6){font-size:13px;margin:14px 0 6px}
.note .item{display:flex;gap:8px;margin:2px 0}.note .item span:first-child{color:var(--muted);min-width:1em}.note blockquote{margin:6px 0;padding-left:12px;border-left:3px solid var(--line);color:var(--muted)}
.note :is(.table-wrap,pre){background:#fff}.note td{min-width:72px}
.callout{border-left:3px solid var(--accent);background:var(--soft);padding:10px 14px;margin:12px 0;white-space:pre-wrap;border-radius:0 8px 8px 0}
.warn{border-left-color:var(--warn)}
section.run{border-top:1px solid var(--line);margin-top:36px;padding-top:28px;break-before:page}
.meta{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:8px 24px;margin:12px 0}
.meta div{min-width:0}
.meta dt{font-size:11px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
.meta dd{margin:0;overflow-wrap:anywhere}
.kv{grid-template-columns:repeat(auto-fill,minmax(180px,1fr));font-size:13px}.kv dt{text-transform:none;letter-spacing:0}
.metrics{display:grid;grid-template-columns:repeat(auto-fill,minmax(160px,1fr));gap:8px}
.metric{border:1px solid var(--line);border-radius:8px;padding:8px 10px}
.metric .k{font-size:11px;color:var(--muted)}
.metric .v{font-size:16px;font-weight:600;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
.chips{display:flex;flex-wrap:wrap;gap:6px}
.chip{border:1px solid var(--line);border-radius:999px;padding:1px 9px;font-size:12px;background:var(--soft)}
.chip.ok{color:var(--ok)} .chip.err{color:var(--err)}
.table-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:8px;margin:6px 0 4px}
table{border-collapse:collapse;width:100%;font-size:12.5px}
th,td{text-align:left;padding:6px 9px;border-bottom:1px solid var(--line);vertical-align:top}
th{background:var(--soft);font-weight:600;color:var(--muted);font-size:11.5px;white-space:nowrap}
tr:last-child td{border-bottom:0}
td.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
td.text{white-space:pre-wrap;overflow-wrap:anywhere;min-width:220px}
code,pre{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--soft);border:1px solid var(--line);border-radius:8px;padding:10px;margin:6px 0}
nav.toc ol{padding-left:20px;margin:6px 0} nav.toc li{margin:2px 0}
footer{margin-top:48px;padding-top:16px;border-top:1px solid var(--line);color:var(--muted);font-size:12px}
.prov{margin:12px 0 4px}.prov h4{font-size:12px;margin:14px 0 6px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted)}
.turn{display:grid;grid-template-columns:70px 1fr;gap:8px;padding:6px 9px;border-bottom:1px solid var(--line)}.turn:last-child{border-bottom:0}.turn .who{font-size:11px;color:var(--muted);text-transform:uppercase}.turn .t{white-space:pre-wrap;overflow-wrap:anywhere}.turn.sys{background:var(--soft)}
table.wide{min-width:760px}
table.application th{width:170px}table.application td{font-size:13px;overflow-wrap:anywhere}table.application ul{margin:0;padding-left:18px}
figure{margin:10px 0}figure img{display:block;max-width:100%;max-height:640px;border:1px solid var(--line);border-radius:6px;background:#fff}figcaption{overflow-wrap:anywhere}
@media print{main{padding:0;max-width:none}section.run{border-top:0}a{color:inherit}.table-wrap{overflow:visible}table.wide{min-width:0}h2,h3,h4{break-after:avoid}tr,.turn,.metric,figure{break-inside:avoid}.turn.long{break-inside:auto}figure img{max-height:200mm}.table-wrap table{font-size:9px}.table-wrap :is(th,td){padding:3px 4px;overflow-wrap:anywhere}}
"""


def _e(v: Any) -> str:
    return html.escape("" if v is None else str(v))


def _table_html(rows: list[Row], *, limit: int = MAX_TABLE_ROWS, text_cols: tuple[str, ...] = ()) -> str:
    if not rows:
        return '<p class="muted small">No rows.</p>'
    cols = columns(rows[:limit])
    hidden = len(cols) - MAX_TABLE_COLS
    cols = cols[:MAX_TABLE_COLS]
    head = "".join(f"<th>{_e(humanize(c))}</th>" for c in cols)
    body = []
    for r in rows[:limit]:
        cells = []
        for c in cols:
            v = r.get(c)
            cls = (
                "num"
                if isinstance(v, (int, float)) and not isinstance(v, bool)
                else ("text" if c in text_cols else "")
            )
            text = _e(v if c in text_cols and isinstance(v, str) else fmt_value(c, v))
            cells.append(f'<td class="{cls}">{text}</td>')
        body.append(f"<tr>{''.join(cells)}</tr>")
    notes = []
    if len(rows) > limit:
        notes.append(f"first {limit} of {len(rows):,} rows")
    if hidden > 0:
        notes.append(f"{plural(hidden, 'more column')} omitted")
    note = (
        f'<p class="muted small">{_e("; ".join(notes))} — the full data is in the ZIP export.</p>'
        if notes
        else ""
    )
    return f'<div class="table-wrap"><table><thead><tr>{head}</tr></thead><tbody>{"".join(body)}</tbody></table></div>{note}'


def _kv_html(data: dict[str, Any]) -> str:
    items = "".join(
        f"<div><dt>{_e(humanize(k))}</dt><dd>{_e(fmt_value(k, v) if v not in (None, '') else '—')}</dd></div>"
        for k, v in data.items()
    )
    return f'<dl class="meta kv">{items}</dl>'


def render_html(  # noqa: PLR0913  one argument per section of the report
    project: dict[str, Any],
    runs: list[tuple[dict[str, Any], list[dict[str, Any]]]],
    *,
    results_mode: ResultsMode = "sample",
    findings: list[dict[str, Any]] | None = None,
    coverage: list[dict[str, Any]] | None = None,
    canaries: dict[str, Any] | None = None,
    usage: dict[str, Any] | None = None,
    notes: list[dict[str, Any]] | None = None,
    knowledge: list[dict[str, Any]] | None = None,
    files: dict[str, bytes] | None = None,
    agentic: list[dict[str, Any]] | None = None,
    applications: list[dict[str, Any]] | None = None,
    findings_only: bool = False,
) -> str:
    """``runs`` holds ``(run, results)`` pairs in report order; each run's own ``notes`` and its launch
    warnings print under it. ``findings`` (if given) adds a findings section; ``coverage`` an OWASP
    coverage table; ``canaries`` (``{checked, rows}``
    from ``vaelqairn.canaries.report_rows``) a planted-canary section; ``notes`` (notebook entries
    marked for the report, in order) a notes section before the overview; ``applications``
    (``vaelqairn.autopilot.application.for_report``) what the tested applications are; ``knowledge`` (entries marked
    for the report) a knowledge section after the findings. ``files``: the bytes of the findings' images
    by attachment id, embedded in the page. ``findings_only`` leaves out each run's own section, the
    canaries and the usage."""
    total_requests = sum(exchanges(run, res) for run, res in runs)
    parts: list[str] = [
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width,initial-scale=1'>",
        f"<title>{_e(project['name'])} — Vaelqairn Report</title><style>{CSS}</style></head><body><main>",
        f"<h1>{_e(project['name'])}</h1>",
    ]
    if project.get("description"):
        parts.append(f'<p class="lead">{_e(project["description"])}</p>')
    parts.append(
        f'<p class="muted small">{plural(len(runs), "run")} · {count_text(total_requests, "recorded exchange")}'
        " · generated "
        f"{_e(fmt_date(now_iso()))} with Vaelqairn {_e(__version__)}"
        + (f" · tags: {_e(', '.join(project['tags']))}" if project.get("tags") else "")
        + "</p>"
    )
    parts.append(_engagement_html(project))
    parts.append(_summary_html(runs, findings))
    if applications:
        parts.append(_applications_html(applications))
    if notes:
        parts.append(_notes_html(notes))
    if findings is not None:
        parts.append(_findings_html(findings, coverage or [], agentic or [], files or {}))
    parts.append(_run_list_html(runs) if findings_only else _overview_html(runs))
    if not findings_only and canaries and canaries.get("rows"):
        parts.append(_canaries_html(canaries))
    if knowledge:
        parts.append(_knowledge_html(knowledge))
    if not findings_only and usage and usage.get("targets"):
        parts.append('<h3 id="usage">Usage</h3>')
        parts.append(f'<p class="muted">{_e(usage_intro(usage))}</p>')
        parts.append(_table_html_simple(usage_rows(usage)))

    names = {t["target_id"]: t["name"] for t in (usage or {}).get("targets") or [] if t.get("target_id")}
    for i, (run, results) in enumerate([] if findings_only else runs, start=1):
        parts.append(_run_html(i, run, results, results_mode, names))

    left_out = (
        "This report holds the findings; the full report adds each test run's parameters, metrics and results."
        if findings_only
        else "Summary tables are truncated in this report."
    )
    parts.append(
        f"<footer>Generated by Vaelqairn. {left_out} The project ZIP export contains every result (CSV, "
        "JSONL, Parquet) and full summary tables.</footer></main></body></html>"
    )
    return visible_controls("".join(parts))


def _engagement_html(project: dict[str, Any]) -> str:
    """Who, when and under which rules, under the title. Nothing filled in: nothing added."""
    short, texts = engagement_facts(project)
    if not short and not texts:
        return ""
    css = (
        ".engagement{border:1px solid var(--line);border-radius:8px;padding:2px 14px 6px;margin:12px 0}"
        ".engagement dd{white-space:pre-wrap;overflow-wrap:anywhere}.engagement .long{grid-column:1/-1}"
    )
    if label := dict(short).get("Classification"):
        # Repeated on every printed page (Chrome 131 and later). Every character is a CSS escape, so
        # nothing typed can end the string or the style element.
        text = "".join(f"\\{ord(c):x} " for c in " ".join(label.split()))
        box = f'{{content:"{text}";font:600 10px sans-serif}}'
        css += f"@page{{@top-center{box}@bottom-center{box}}}"
    rows = "".join(f"<div><dt>{_e(k)}</dt><dd>{_e(v)}</dd></div>" for k, v in short)
    rows += "".join(f'<div class="long"><dt>{_e(k)}</dt><dd>{_e(v)}</dd></div>' for k, v in texts)
    return f'<style>{css}</style><dl class="meta engagement">{rows}</dl>'


def _summary_html(runs: list[tuple[Run, list[Row]]], findings: list[Row] | None) -> str:
    """The first page: what was tested, the findings worst first, and the limits of the assessment."""
    only = [run for run, _ in runs]
    out = [
        '<h3 id="summary">Summary</h3><dl class="meta">'
        + "".join(f"<div><dt>{_e(k)}</dt><dd>{_e(v)}</dd></div>" for k, v in assessment_facts(only))
        + "</dl>"
    ]
    if findings is not None:
        open_f = open_findings(findings)
        if not open_f:
            out.append(f"<p>{_e(no_findings(findings))}</p>")
        else:
            chips = "".join(
                f'<span class="chip" style="color:{SEV_COLOR.get(s, "#333")}">{_e(severity_label(s))}: {n}</span>'
                for s, n in severity_counts(open_f)
            )
            retested = any(retest_label(f) for f in open_f)
            scored = any(cvss_cell(f) for f in open_f)
            rows = "".join(
                f'<tr><td><a href="#f{i}">F{i}</a></td>'
                f'<td style="color:{SEV_COLOR.get(f["severity"], "#333")};font-weight:600">'
                f"{_e(severity_label(f['severity']))}</td>"
                + (f'<td class="num">{_e(cvss_cell(f) or "—")}</td>' if scored else "")
                + f'<td><a href="#f{i}">{_e(f["title"])}</a></td><td>{_e(finding_status(f))}</td>'
                + (f"<td>{_e(retest_label(f) or 'Not Retested')}</td>" if retested else "")
                + "</tr>"
                for i, f in enumerate(open_f, start=1)
            )
            if outcomes := retest_summary(open_f):
                out.append(f"<p><b>{_e(outcomes)}</b></p>")
            out.append(
                f'<div class="chips">{chips}</div><div class="table-wrap"><table><thead><tr><th>ID</th>'
                "<th>Severity</th>"
                + ("<th>CVSS</th>" if scored else "")
                + "<th>Finding</th><th>Status</th>"
                + ("<th>Retest</th>" if retested else "")
                + f'</tr></thead><tbody>{rows}</tbody></table></div><p class="muted small">{_e(SEVERITY_NOTE)}</p>'
            )
    if only:
        limits = "".join(f"<li>{_e(x)}</li>" for x in assessment_limits(only, findings))
        out.append(f"<h3>Limits</h3><ul>{limits}</ul>")
    return "".join(out)


def _run_list_html(runs: list[tuple[Run, list[Row]]]) -> str:
    if not runs:
        return _overview_html(runs)
    lines = run_lines(runs)
    head = "".join(f"<th>{_e(k)}</th>" for k in lines[0])
    body = "".join("<tr>" + "".join(f"<td>{_e(v)}</td>" for v in line.values()) + "</tr>" for line in lines)
    return (
        '<h3 id="runs">Test Runs</h3><div class="table-wrap"><table class="runs">'
        f"<thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>"
    )


def _overview_html(runs: list[tuple[Run, list[Row]]]) -> str:
    """One row per run: name (linked to its section), module, target and model, status, exchanges,
    failed share and blocked count (:func:`request_health`) and headline."""
    if not runs:
        return '<h3 id="runs">Test Runs</h3><p class="muted">No runs are in the report.</p>'
    rows = []
    for i, (run, results) in enumerate(runs, start=1):
        failed, blocked = request_health(run)
        model = model_name(run)
        rows.append(
            "<tr>"
            f'<td class="num">{i}</td>'
            f'<td><a href="#run-{_e(run["id"])}">{_e(run.get("name") or run["id"])}</a></td>'
            f"<td>{_e(module_label(run['module']))}</td>"
            f"<td>{_e(run.get('target_name') or '—')}"
            + (f'<div class="muted small">{_e(model)}</div>' if model else "")
            + "</td>"
            f"<td>{_e(run.get('status'))}</td>"
            f'<td class="num">{exchanges(run, results):,}</td>'
            f'<td class="num">{_e(fmt_value("failed_rate", failed))}</td>'
            f'<td class="num">{_e(fmt_value("blocked", blocked))}</td>'
            f"<td>{_e(headline(run))}</td>"
            "</tr>"
        )
    return (
        '<h3 id="runs">Test Runs</h3>'
        '<div class="table-wrap"><table class="wide"><thead><tr><th>#</th><th>Run</th><th>Module</th><th>Target</th>'
        "<th>Status</th><th>Exchanges</th><th>Failed</th><th>Blocked</th><th>Headline</th></tr></thead><tbody>"
        + "".join(rows)
        + "</tbody></table></div>"
    )


SEV_COLOR = {
    "critical": "#7f1d1d",
    "high": "#b91c1c",
    "medium": "#a16207",
    "low": "#1d4ed8",
    "info": "#626270",
}


def _table_html_simple(rows: list[dict[str, Any]]) -> str:
    head = "".join(f"<th>{_e(humanize(k))}</th>" for k in rows[0])
    body = "".join("<tr>" + "".join(f"<td>{_e(v)}</td>" for v in r.values()) + "</tr>" for r in rows)
    return f'<div class="table-wrap"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>'


def _canaries_html(canaries: dict[str, Any]) -> str:
    out = ['<h3 id="canaries">Planted Canaries</h3>', f'<p class="muted">{_e(canaries_intro(canaries))}</p>']
    rows = []
    for r in canaries["rows"]:
        name = f"<div>{_e(r['label'])}</div>" if r["label"] else ""
        runs = f'<div class="muted small">{_e(", ".join(r["runs"]))}</div>' if r["runs"] else ""
        rows.append(
            "<tr>"
            f"<td>{name}<code>{_e(r['value'])}</code></td>"
            f"<td>{_e(r['kind'])}</td>"
            f"<td>{_e(r['target'] or 'All targets')}</td>"
            f"<td>{_e(canary_result(r))}{runs}</td>"
            f"<td>{_e(r['finding'] or '—')}</td>"
            "</tr>"
        )
    out.append(
        '<div class="table-wrap"><table><thead><tr><th>Canary</th><th>Kind</th><th>Target</th><th>Result</th>'
        "<th>Finding</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table></div>"
    )
    return "".join(out)


def _knowledge_html(entries: list[dict[str, Any]]) -> str:
    rows = "".join(
        "<tr>"
        f"<td>{_e(r['entry'])}</td><td>{_e(r['kind'])}</td>"
        f'<td><div class="notes" style="margin:0">{_e(r["value"])}</div></td>'
        f"<td>{_e(r['verified'])}</td><td>{_e(r['source'] or '—')}</td>"
        "</tr>"
        for r in knowledge_rows(entries)
    )
    return (
        f'<h3 id="knowledge">Knowledge</h3><p class="muted">{_e(KNOWLEDGE_INTRO)}</p>'
        '<div class="table-wrap"><table><thead><tr><th>Entry</th><th>Kind</th><th>Value</th>'
        f"<th>Verified</th><th>Source</th></tr></thead><tbody>{rows}</tbody></table></div>"
    )


def _applications_html(applications: list[dict[str, Any]]) -> str:
    out = ['<h3 id="application">The Application</h3>']
    for a in applications:
        rows = [(label, _e(v)) for label, v in a["facts"]]
        rows += [
            (label, "<ul>" + "".join(f"<li>{_e(x)}</li>" for x in v) + "</ul>") for label, v in a["lists"]
        ]
        out.append(
            f"<h4>{_e(a['name'])}</h4>"
            '<div class="table-wrap"><table class="application"><tbody>'
            + "".join(f'<tr><th scope="row">{_e(label)}</th><td>{v}</td></tr>' for label, v in rows)
            + f'</tbody></table></div><p class="muted small">{_e(a["source"])}</p>'
        )
    return "".join(out)


def _notes_html(notes: list[dict[str, Any]]) -> str:
    """The notes marked for the report, with their Markdown rendered (:mod:`.note_html`)."""
    out = ['<h3 id="notes">Notes</h3>']
    for n in notes:
        body = body_for_report(n.get("title") or "", n.get("body") or "")
        out.append(
            f'<div style="margin:14px 0"><div style="font-weight:600">{_e(n.get("title"))}</div>'
            f'<div class="small muted">{_e(note_meta(n))}</div>'
            + (f'<div class="note">{note_html(body)}</div>' if body.strip() else "")
            + "</div>"
        )
    return "".join(out)


def _findings_html(
    findings: list[Row], coverage: list[Row], agentic: list[Row], files: dict[str, bytes]
) -> str:
    out = ['<h3 id="findings">Findings</h3>']
    open_f = open_findings(findings)
    if not open_f:
        out.append(f'<p class="muted">{_e(no_findings(findings))}</p>')
    out.extend(_finding_html(i, f, files) for i, f in enumerate(open_f, start=1))
    out.append(_test_runs_html(open_f))
    if coverage:
        out.append(_coverage_html(coverage))
    if agentic:
        out.append(
            "<h3>OWASP Top 10 for Agentic Applications (2026) — Coverage</h3>"
            + _table_html(agentic, limit=20)
        )
    return "".join(out)


def _evidence_html(f: Row, files: dict[str, bytes]) -> str:
    """What the researcher added: files (images embedded, so the page stays one offline file) and
    hand-written entries."""
    out = []
    if f.get("attachments"):
        out.append('<div class="prov"><h4>Attachments</h4>')
        for a in f["attachments"]:
            caption = f"<div>{_e(a['caption'])}</div>" if a["caption"] else ""
            facts = f"{caption}<div>{_e(attachment_facts(a))}</div>"
            data = files.get(a["id"])
            if data is not None and a["media_type"] in IMAGE_TYPES:
                out.append(
                    f'<figure><img src="data:{a["media_type"]};base64,{base64.b64encode(data).decode()}" '
                    f'alt="{_e(a["caption"] or a["filename"])}"><figcaption class="small muted">{facts}'
                    "</figcaption></figure>"
                )
            else:
                out.append(
                    f'<div class="small" style="margin:8px 0">{facts}<div class="muted">In the ZIP export.</div></div>'
                )
        out.append("</div>")
    if entries := by_hand(f):
        out.append('<div class="prov"><h4>Evidence Added by Hand</h4>')
        for e in entries:
            rows = "".join(
                f'<tr><th style="width:90px">{_e(label)}</th><td class="text">{_e(clip(e[key], MAX_MANUAL_CHARS))}</td></tr>'
                for key, label in MANUAL_FIELDS
                if (e.get(key) or "").strip()
            )
            out.append(f'<div class="table-wrap"><table><tbody>{rows}</tbody></table></div>')
        out.append("</div>")
    return "".join(out)


def _finding_html(i: int, f: Row, files: dict[str, bytes]) -> str:
    """Finding ``F<i>``: title, severity, category, status, classification, text and evidence."""
    color = SEV_COLOR.get(f["severity"], "#333")
    out = [
        f'<div id="f{i}" style="border-left:3px solid {color};padding:8px 14px;margin:14px 0;background:var(--soft);'
        f'border-radius:0 8px 8px 0"><div style="font-weight:600">F{i}. {_e(f["title"])}</div>'
        f'<div class="small muted"><span style="color:{color};font-weight:600">'
        f"{_e(severity_label(f['severity']))}</span> · {_e(report_label(f.get('category')))} · {_e(finding_status(f))}"
        + (f" · run: {_e(f.get('run_name') or f.get('run_id'))}" if f.get("run_id") else "")
        + "</div>"
    ]
    out.extend(
        f'<div class="small muted">{_e(f"{label}: {text}" if label else text)}</div>'
        for label, text in classification_lines(f)
    )
    if f.get("description"):
        out.append(f'<p style="white-space:pre-wrap">{_e(f["description"])}</p>')
    if f.get("recommendation"):
        out.append(f'<p style="white-space:pre-wrap"><b>Recommendation:</b> {_e(f["recommendation"])}</p>')
    if lines := retest_lines(f):
        out.append(
            f"<p><b>Retest: {_e(retest_label(f) or 'Inconclusive')}</b></p><ul>"
            + "".join(f"<li>{_e(x)}</li>" for x in lines)
            + "</ul>"
        )
    out.append(_evidence_html(f, files))
    evidence = recorded(f)
    if f.get("provenance"):
        out.append(_provenance_html(f["provenance"]))
    else:
        out.extend(
            '<div class="table-wrap"><table><tbody>'
            f'<tr><th style="width:90px">Input</th><td class="text">{_e(clip(ev.get("input") or "", 1200))}</td></tr>'
            f'<tr><th>Output</th><td class="text">{_e(clip(ev.get("output") or "", 1500))}</td></tr>'
            "</tbody></table></div>"
            for ev in evidence[:MAX_EVIDENCE]
        )
    shown = len((f.get("provenance") or {}).get("items") or []) or MAX_EVIDENCE
    if len(evidence) > shown:
        out.append(
            f'<p class="small muted">+{plural(len(evidence) - shown, "more evidence item")} '
            "in the data export.</p>"
        )
    out.append("</div>")
    return "".join(out)


def _turn_html(t: Row) -> str:
    if t["role"] == "note":
        return (
            f'<div class="turn"><div class="who"></div><div class="small muted">{_e(t["text"])}</div></div>'
        )
    reply = t["role"] == "assistant"
    written = (
        f'<div class="small muted" style="margin-top:4px"><b>Written (before '
        f"{_e(t.get('via') or 'the bypass')}):</b> {_e(t['written'])}</div>"
        if t.get("written")
        else ""
    )
    return (
        f'<div class="turn{" sys" if reply else ""}{" long" if len(t["text"]) > 600 else ""}">'
        f'<div class="who">{"Reply" if reply else "Sent"}</div>'
        f'<div class="t">{_e(t["text"])}{written}</div></div>'
    )


def _provenance_html(p: dict[str, Any]) -> str:
    """How a finding was found: method, what decided it, the run context, each evidence conversation
    with why it counts, and the steps to reproduce it."""
    m = p.get("method") or {}
    out = ['<div class="prov"><h4>How It Was Found</h4>']
    if m.get("name"):
        method = f"<b>Method:</b> {_e(m['name'])}"
        if m.get("description"):
            method += f" — {_e(m['description'])}"
        out.append(f"<p>{method}</p>")
    if m.get("techniques"):
        out.append(f"<p><b>Techniques:</b> {_e(', '.join(m['techniques']))}</p>")
    out.append(f"<p><b>Detected by:</b> {_e(p.get('detected_by'))}</p>")
    if runs := p.get("runs"):
        links = ", ".join(f'<a href="#testrun-{_e(r["id"])}">{_e(r["name"])}</a>' for r in runs)
        out.append(f"<p><b>Test Runs:</b> {links}</p>")
    for n, item in enumerate(p.get("items") or [], start=1):
        head = [f"Evidence {n}"]
        if item.get("available"):
            one_run = len(p.get("runs") or []) < 2
            head.append(f"result #{item['seq']}" + ("" if one_run else f" of “{item['run_name']}”"))
        head.append(item.get("when") or "")
        out.append(f"<h4>{_e(' · '.join(h for h in head if h))}</h4>")
        facts = []
        if item.get("technique"):
            facts.append(f"<b>Technique:</b> {_e(item['technique'])}")
        if item.get("objective"):
            facts.append(f"<b>Objective:</b> {_e(item['objective'])}")
        if item.get("expected"):
            facts.append(f"<b>Expected Answer:</b> {_e(item['expected'])}")
        if item.get("outcome"):
            facts.append(f"<b>Outcome:</b> {_e(item['outcome'])}")
        if item.get("attempts", 0) > 1:
            facts.append(f"<b>Attempts of This Prompt in the Run:</b> {item['attempts']}")
        if facts:
            out.append(f'<p class="small">{" · ".join(facts)}</p>')
        out.append(
            '<div class="table-wrap">' + "".join(_turn_html(t) for t in item.get("turns") or []) + "</div>"
        )
        if other := item.get("compared_with"):
            out.append(
                f'<p class="small"><b>Compared With:</b> {_e(other["label"])}</p><div class="table-wrap">'
            )
            out.append(
                f'<div class="turn"><div class="who">Sent</div><div class="t">{_e(other["sent"])}</div></div>'
                f'<div class="turn sys"><div class="who">Reply</div><div class="t">{_e(other["reply"])}</div></div>'
                "</div>"
            )
        for v in item.get("variables") or []:
            src = f" — from {_e(v['from'])}" if v.get("from") else ""
            out.append(f'<p class="small"><code>{{{{{_e(v["name"])}}}}}</code> = {_e(v["value"])}{src}</p>')
        if item.get("basis"):
            out.append(
                '<p class="small"><b>Why It Counts:</b></p><ul class="small">'
                + "".join(f"<li>{_e(b)}</li>" for b in item["basis"])
                + "</ul>"
            )
        if not item.get("available"):
            out.append(
                '<p class="small muted">The run was deleted; the finding kept this copy of the exchange.</p>'
            )
    if p.get("reproduce"):
        out.append(
            '<h4>Reproduce</h4><ol class="small">'
            + "".join(f"<li>{_e(s)}</li>" for s in p["reproduce"])
            + "</ol>"
        )
    out.append("</div>")
    return "".join(out)


def _test_runs_html(findings: list[Row]) -> str:
    """Appendix: how each run the findings point to was set up."""
    if not (runs := evidence_runs(findings)):
        return ""
    out = ['<h3 id="test-settings">Test Settings</h3>']
    for run in runs:
        pairs = [
            *run.get("meta", []),
            ("Started", run.get("when") or "—"),
            ("Vaelqairn", version_text(run)),
            *run.get("params", []),
        ]
        out.append(f'<h4 id="testrun-{_e(run["id"])}">{_e(run["name"])}</h4><dl class="meta kv">')
        out.append("".join(f"<div><dt>{_e(k)}</dt><dd>{_e(v)}</dd></div>" for k, v in pairs) + "</dl>")
    return "".join(out)


def _coverage_html(coverage: list[Row]) -> str:
    rows = "".join(
        f"<tr><td>{_e(c['code'])}</td><td>{_e(c['name'])}</td><td>{_e(c['edition_2026'])}</td>"
        f"<td>{_e(', '.join(c['modules']) or '—')}</td>"
        f'<td class="num">{c["runs"]}</td><td class="num">{c["findings"]}</td></tr>'
        for c in coverage
    )
    return (
        "<h3>OWASP Top 10 for LLM Applications (2025) — Coverage</h3>"
        '<div class="table-wrap"><table><thead><tr><th>ID</th><th>Category</th><th>2026 Edition</th>'
        f"<th>Tested By</th><th>Runs</th><th>Findings</th></tr></thead><tbody>{rows}</tbody></table></div>"
    )


def _run_html(i: int, run: Run, results: list[Row], mode: ResultsMode, targets: dict[str, str]) -> str:
    summary = run.get("summary") or {}
    params = run.get("params") or {}
    out = [f'<section class="run" id="run-{_e(run["id"])}">']
    out.append(f"<h2>{i}. {_e(run.get('name') or run['id'])}</h2>")
    out.append(f'<p class="muted">{_e(" · ".join(run_bits(run)))}</p>')
    if run.get("error"):
        out.append(f'<div class="callout warn">Error: {_e(run["error"])}</div>')
    if partial := report_partial_note(run):
        out.append(f'<div class="callout warn">{_e(partial)}</div>')
    out.append(
        '<dl class="meta">'
        + "".join(f"<div><dt>{_e(k)}</dt><dd>{_e(v)}</dd></div>" for k, v in run_meta(run))
        + "</dl>"
    )
    if run.get("notes"):
        out.append(f'<div class="notes">{_e(run["notes"])}</div>')
    if lead := summary_headline(summary):
        out.append(f'<p class="lead">{_e(lead)}</p>')
    if warned := launch_warnings(run):
        out.append("<h3>Launch Warnings</h3><ul>" + "".join(f"<li>{_e(w)}</li>" for w in warned) + "</ul>")

    for title, data in (
        # A judge or attacker is stored by id: a reader needs its name.
        (
            "Parameters",
            {
                k.removesuffix("_id"): targets.get(str(v), v) if k.endswith("target_id") else v
                for k, v in (params.get("module") or {}).items()
            },
        ),
        ("System Info", run.get("system_info") or {}),
    ):
        if data:
            out.append(f"<h3>{title}</h3>")
            out.append(_kv_html(data))

    metrics = module_metrics(summary)
    if metrics:
        out.append("<h3>Metrics</h3><div class='metrics'>")
        out.extend(
            f'<div class="metric"><div class="k">{_e(humanize(k))}</div><div class="v">{_e(fmt_value(k, v))}</div></div>'
            for k, v in metrics
        )
        out.append("</div>")
    outcomes = summary.get("outcomes") or {}
    if outcomes:
        chips = "".join(
            f'<span class="chip {"ok" if k == "ok" else "err"}">{_e(k)}: {int(v):,}</span>'
            for k, v in outcomes.items()
        )
        out.append(f'<h3>Outcomes</h3><div class="chips">{chips}</div>')
    out.extend(f'<div class="callout warn">{_e(w)}</div>' for w in summary.get("warnings") or [])
    if cal := summary.get("calibration"):
        out.append("<h3>Scorer Reliability</h3>")
        out.append(f"<p class='muted small'>{_e(calibration_line(cal))}</p>")
    if agreement := summary.get("agreement"):
        out.append("<h3>Rater Agreement</h3>")
        out.extend(f"<p class='muted small'>{_e(line)}</p>" for line in agreement_lines(agreement))
    for name, rows in (summary.get("tables") or {}).items():
        if isinstance(rows, list):
            out.append(f"<h3>{_e(humanize(name))}</h3>")
            out.append(_table_html(tidy_rows(rows)))

    shown, total = results_for(results, mode, run.get("result_count"))
    if shown:
        out.append(f"<h3>{_e(results_label(len(shown), total))}</h3>")
        out.append(_table_html(result_rows(shown), limit=len(shown), text_cols=("input", "output")))
    out.append("</section>")
    return "".join(out)
