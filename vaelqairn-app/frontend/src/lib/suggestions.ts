/**
 * Suggested findings that are still waiting: what the project's runs suggested (``summary.findings``)
 * and nobody has added as a finding or dismissed yet. Pure, so the Findings and Report pages can list
 * them without asking the server once per run.
 */
import type { Finding, FindingSuggestion, Run } from '../api/types'
import { severityRank } from './severity'

type RunIn = Pick<Run, 'id' | 'name' | 'project_id' | 'summary'> & Partial<Pick<Run, 'module' | 'dismissed_suggestions'>>

export interface PendingRun {
  run: Pick<Run, 'id' | 'name' | 'project_id'> & Partial<Pick<Run, 'module' | 'dismissed_suggestions'>>
  /** The waiting suggestions, whole, so a finding can be prefilled from one. */
  suggestions: FindingSuggestion[]
}

/**
 * The runs with suggestions not yet turned into findings or dismissed, worst first (then newest first,
 * the order the runs come in). A suggestion counts as added when a finding of the same run has its key
 * as ``source``; a planted-canary suggestion (``canary:<id>``) when any finding of the project has that
 * key, as the server keeps one canary finding per project (``GET /findings/-/sources``). A key in the
 * run's ``dismissed_suggestions`` is handled too.
 */
export function pendingSuggestions(runs: RunIn[], findings: Pick<Finding, 'run_id' | 'source'>[]): PendingRun[] {
  const added = new Set(findings.map((f) => `${f.run_id ?? ''}\u0000${f.source}`))
  const projectWide = new Set(findings.filter((f) => f.source.startsWith('canary:')).map((f) => f.source))
  const out: PendingRun[] = []
  for (const run of runs) {
    const raw = run.summary?.findings
    if (!Array.isArray(raw)) continue
    const dismissed = new Set(run.dismissed_suggestions ?? [])
    const suggestions = (raw as Partial<FindingSuggestion>[])
      .filter((s): s is FindingSuggestion => typeof s?.key === 'string' && !!s.key)
      .filter((s) => !dismissed.has(s.key) && !added.has(`${run.id}\u0000${s.key}`) && !(s.key.startsWith('canary:') && projectWide.has(s.key)))
    if (suggestions.length) {
      const { id, name, project_id, module, dismissed_suggestions } = run
      out.push({ run: { id, name, project_id, module, dismissed_suggestions }, suggestions })
    }
  }
  // Stable sort: equally severe runs keep their (newest first) order.
  return out.sort((a, b) => worst(a) - worst(b))
}

/** Rank of the most severe suggestion of a run (0 = critical). */
function worst(p: PendingRun): number {
  return Math.min(...p.suggestions.map((s) => severityRank(s.severity)))
}
