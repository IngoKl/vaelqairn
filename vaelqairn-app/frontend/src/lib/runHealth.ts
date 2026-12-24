import type { Run } from '../api/types'

export interface RunFailure {
  /**
   * ``all``: every request failed in a run that completed or stopped on its own (the failure streak or
   * the request cap), so the target was probably down. A cancelled run stays ``some``.
   */
  kind: 'all' | 'some'
  /** Infrastructure failures (timeouts, network errors, rate limits, HTTP 5xx). */
  failed: number
  total: number
  /** Failed share, 0–1. */
  share: number
  /** Rejections the module provoked on purpose (e.g. over-long messages); not counted as failed. */
  expected: number
  /** Rejections by the application (``app_error``, HTTP 4xx): a defence, not counted as failed. */
  blocked: number
}

/**
 * Failed requests of a run, from ``summary.outcome_totals`` (``null`` when none failed or unknown).
 * Only infrastructure failures count. Expected rejections (``outcome_totals.expected``) and
 * application rejections (``outcome_totals.blocked``) are not failures; the backend counts them only
 * when some request succeeded, so a target that rejects everything still shows as "all" failed. Runs
 * stored before ``blocked`` existed count their rejections as failed.
 */
export function runFailure(run: Pick<Run, 'status' | 'summary'> & { module?: string }): RunFailure | null {
  const totals = run.summary?.outcome_totals
  const total = totals?.total ?? 0
  const failed = totals?.failed ?? 0
  const expected = totals?.expected ?? 0
  const blocked = totals?.blocked ?? 0
  if (!totals || !(total > 0) || !(failed > 0)) return null
  const kind = (run.status === 'completed' || run.status === 'stopped') && failed === total ? 'all' : 'some'
  return { kind, failed, total, share: failed / total, expected, blocked }
}

/** Requests of a run the application rejected (``outcome_totals.blocked``; ``null`` when none or unknown). */
export function runBlocked(run: Pick<Run, 'summary'>): { blocked: number; total: number } | null {
  const totals = run.summary?.outcome_totals
  const total = totals?.total ?? 0
  const blocked = totals?.blocked ?? 0
  return total > 0 && blocked > 0 ? { blocked, total } : null
}

/**
 * The failed share as a badge value: "<1%" for a few failures, ">99%" when only a few succeeded
 * (rounding would claim "100%"), "100%" only when every request failed.
 */
export function failedShareText(f: Pick<RunFailure, 'failed' | 'total'>): string {
  return shareText(f.failed, f.total)
}

/** A share of a run's requests as a badge value (see :func:`failedShareText`). */
export function shareText(part: number, total: number): string {
  if (!(total > 0)) return '—'
  if (part >= total) return '100%'
  const pct = (part / total) * 100
  if (pct < 1) return '<1%'
  return Math.round(pct) >= 100 ? '>99%' : `${Math.round(pct)}%`
}

/** Wall-clock duration in seconds (``null`` until the run has started and finished). */
export function runDurationSeconds(run: Pick<Run, 'started_at' | 'finished_at'>): number | null {
  if (!run.started_at || !run.finished_at) return null
  const ms = Date.parse(run.finished_at) - Date.parse(run.started_at)
  return Number.isFinite(ms) && ms >= 0 ? ms / 1000 : null
}

/** Launch estimate notes about cost, duration or authorisation: decisions taken when the run was started. */
const PRE_LAUNCH_NOTES = /^(The estimate |Each (probe is also sent|conversation sends|round sends)|Long answers can take|The length sweep includes very long messages|These probes deliberately request maximal output|Wordlist path probing sends|Will map )/

/** The launch warnings that still matter when reading the results: parts skipped, limited or weaker. */
export function resultWarnings(warnings: readonly unknown[] | undefined): string[] {
  return (warnings ?? []).filter((w): w is string => typeof w === 'string' && !!w.trim() && !PRE_LAUNCH_NOTES.test(w))
}

type Scored = Pick<Run, 'module' | 'summary'>

/** Whose rules gave a run its verdicts; ``null`` for a run without any (a chat session, no summary yet). */
function scoredBy({ module, summary }: Scored): string | null {
  if (module === 'chat' || !summary?.outcome_totals || summary.summary_error) return null
  return summary.scored_with ? `version ${summary.scored_with}` : 'an earlier version'
}

/** The version that summarised a run when it is not the ``current`` one: rules for verdicts change between versions. */
export function otherScoring(run: Scored, current: string | undefined): string | null {
  const by = scoredBy(run)
  return current && by !== `version ${current}` ? by : null
}

/** "version 0.1.0 and version 0.2.0" when the runs were not all summarised by the same one, else ``null``. */
export function mixedScoring(runs: Scored[]): string | null {
  const versions = new Set(runs.map(scoredBy).filter((v) => v !== null))
  return versions.size > 1 ? [...versions].sort().join(' and ') : null
}

/** Run statuses that ended before the plan was done; the run page explains them in a note of its own. */
export const STOPPED_STATUSES: ReadonlySet<string> = new Set(['cancelled', 'stopped', 'interrupted'])

/**
 * The run as its summary view should show it: a stopped run's page already says it is partial (the
 * stopped note and the progress bar), so the summary's own "Partial run: …" warning is left out there
 * (reports keep it). Other runs come back unchanged.
 */
export function withoutPartialWarning<T extends Pick<Run, 'status' | 'error' | 'summary'>>(run: T): T {
  const warnings = run.summary?.warnings
  if (!run.error || !STOPPED_STATUSES.has(run.status) || !warnings?.some((w) => w.startsWith('Partial run:'))) return run
  return { ...run, summary: { ...run.summary, warnings: warnings.filter((w) => !w.startsWith('Partial run:')) } }
}

/** Whether the application rejected every request (HTTP 4xx, a filter): the target is up, so checking
 * its connection would not help. */
export const allRejected = (outcomes: readonly { outcome: string }[]): boolean => outcomes.length > 0 && outcomes.every((r) => r.outcome === 'app_error')

export interface OutcomeChip {
  kind: 'ok' | 'blocked' | 'expected' | 'failed'
  label: string
  count: number
}

/**
 * A run's outcomes in the words of the run list, when the application rejected requests: "Blocked" (a
 * defence) and "Failed" rather than one "HTTP Error" for both. ``null``: show the outcomes as recorded.
 */
export function outcomeChips(totals: { total?: number; failed?: number; blocked?: number; expected?: number } | undefined): OutcomeChip[] | null {
  const { total = 0, failed = 0, blocked = 0, expected = 0 } = totals ?? {}
  if (!blocked && !expected) return null
  const chips: OutcomeChip[] = [
    { kind: 'ok', label: 'OK', count: total - failed - blocked - expected },
    { kind: 'blocked', label: 'Blocked', count: blocked },
    { kind: 'expected', label: 'Expected Rejections', count: expected },
    { kind: 'failed', label: 'Failed', count: failed },
  ]
  return chips.filter((c) => c.count > 0)
}
