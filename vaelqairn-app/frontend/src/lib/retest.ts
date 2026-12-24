/** Retesting several findings at once: which are open, and what the retests said. Pure. */
import type { Finding, FindingStatus, Retest, RetestCheck, RetestPlan } from '../api/types'

export type RetestOutcome = RetestCheck['outcome']

/** Unfixed problems. A fixed one is closed and an accepted risk is a decision not to fix: sending its attacks again answers nothing. */
export const RETEST_STATUSES: readonly FindingStatus[] = ['open', 'confirmed']

export const openForRetest = <T extends { status: FindingStatus }>(findings: T[]): T[] => findings.filter((f) => RETEST_STATUSES.includes(f.status))

/** A finding the researcher may mark as fixed: its retest did not reproduce it and it is still open. */
export const canMarkFixed = (f: Pick<Finding, 'status'>, retest: Retest | undefined): boolean => retest?.outcome === 'not_reproduced' && RETEST_STATUSES.includes(f.status)

const WORDS: [RetestOutcome, (n: number) => string][] = [
  ['reproduced', (n) => (n === 1 ? 'still reproduces' : 'still reproduce')],
  ['not_reproduced', () => 'not reproduced'],
  ['inconclusive', () => 'inconclusive'],
  ['running', () => 'running'],
]

/** Whether a retest run is queued or running. One run can already have shown the finding again. */
export const stillRunning = (retest: Retest | undefined): boolean => !!retest?.checks.some((c) => c.outcome === 'running')

export interface RetestSummary {
  counts: { outcome: RetestOutcome; n: number; label: string }[]
  /** When the newest retest run finished (or started). */
  latest: string | null
}

/** How the retested findings of a project came out; false positives are not counted, as in the report. */
export function retestSummary(findings: Pick<Finding, 'id' | 'status'>[], retests: Record<string, Retest>): RetestSummary | null {
  const seen = findings.flatMap((f) => (f.status !== 'false_positive' && retests[f.id]?.outcome ? [retests[f.id]] : []))
  if (!seen.length) return null
  const counts = WORDS.flatMap(([outcome, words]) => {
    const n = seen.filter((r) => r.outcome === outcome).length
    return n ? [{ outcome, n, label: `${n} ${words(n)}` }] : []
  })
  const times = seen.flatMap((r) => r.checks.flatMap((c) => (c.when ? [c.when] : []))).sort()
  return { counts, latest: times[times.length - 1] ?? null }
}

/** "Retest of December 23". */
export function retestTitle(latest: string | null): string {
  const date = latest ? new Date(latest) : null
  return date && !Number.isNaN(date.getTime()) ? `Retest of ${date.toLocaleDateString('en-US', { day: 'numeric', month: 'long' })}` : 'Retest'
}

/** Each launch warning once, with the runs of the plan it applies to. */
export function planWarnings(runs: RetestPlan['runs']): { text: string; runs: string[] }[] {
  const seen = new Map<string, string[]>()
  for (const r of runs) for (const w of r.warnings) seen.set(w, [...(seen.get(w) ?? []), r.name])
  return [...seen].map(([text, names]) => ({ text, runs: names }))
}

/** Retest runs still queued or running, last in the queue first: cancelled in that order none starts in between. */
export function pendingRetestRuns(retests: Record<string, Retest>): string[] {
  const at = new Map<string, string>()
  for (const r of Object.values(retests)) for (const c of r.checks) if (c.outcome === 'running') at.set(c.run_id, c.when ?? '')
  return [...at].sort((a, b) => b[1].localeCompare(a[1])).map(([id]) => id)
}
