/** Pure helpers for the Run Assessment dialog. */
import type { RunEstimate } from '../api/types'
import { fmtMoney } from './cost'

/** One module's estimate in the assessment: its request count and warnings, or why it cannot run. */
export type ModuleEstimate = { requests: number; warnings: string[]; results?: number; durationS?: number | null; cost?: RunEstimate['cost'] } | { error: string }

/** What one target's runs will cost: ``helper`` requests go to judges and attackers, ``durationS`` is
 * what the target's rate limit alone takes (``null``: no rate limit, so it depends on reply times). */
export function targetTotals(estimates: ModuleEstimate[]): { runs: number; requests: number; helper: number; durationS: number | null } {
  const out = { runs: 0, requests: 0, helper: 0, durationS: null as number | null }
  for (const e of estimates) {
    if ('error' in e) continue
    out.runs += 1
    out.requests += e.requests
    out.helper += e.results ? Math.max(0, e.requests - e.results) : 0
    if (e.durationS != null) out.durationS = (out.durationS ?? 0) + e.durationS
  }
  return out
}

/** The sum of the measured costs, saying what it leaves out; nothing when nothing was measured.
 * ``unit`` names what each estimate is ("module", or "run" with several targets). */
export function assessmentCostNote(estimates: ModuleEstimate[], unit: 'module' | 'run'): string | null {
  const runnable = estimates.filter((e) => !('error' in e))
  const costs = runnable.flatMap((e) => ('cost' in e && e.cost ? [e.cost] : []))
  if (!costs.length) return null
  const sum = fmtMoney(
    costs.reduce((n, c) => n + c.amount, 0),
    costs[0].currency,
  )
  const head = `Est. Cost: about ${sum}`
  const tail = 'Judge and attacker calls are not included.'
  if (costs.length === runnable.length) return `${head} for the tested ${unit === 'run' ? 'systems' : 'system'}. ${tail}`
  return `${head} for ${costs.length} of ${runnable.length} ${unit}s; the rest has no earlier measurement or price. ${tail}`
}

/**
 * The note under a module that cannot run: the estimate's error in words a user can act on. A
 * missing attacker (the server's "Attacker Target: Field required") becomes "Needs an attacker…".
 */
export function assessmentEstimateNote(estimate: ModuleEstimate, opts: { needsAttacker?: boolean } = {}): string | null {
  if (!('error' in estimate)) return null
  const msg = estimate.error.replace(/^Invalid parameters:\s*/i, '')
  if (opts.needsAttacker && /attacker/i.test(msg)) return 'Needs an attacker target: pick one under Attacker LLM.'
  if (/field required/i.test(msg)) return `Needs a value the assessment does not set (${msg.replace(/:\s*field required/i, '')}): start it from New Run.`
  return msg
}
