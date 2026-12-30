/** Pure helpers for the Run Assessment dialog. */
import type { RunEstimate } from '../api/types'
import { fmtMoney } from './cost'
import { listInWords } from './moduleParams'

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
 * The help under Attacker LLM. ``modules`` are the listed ones that take an attacker; ``hasAttacker``
 * says whether one is set (picked, saved with the set, or the default). Without one, the modules that
 * require it cannot be picked, so the text names them, and where to get a model when there is none
 * to pick (``anyModel``).
 */
export function attackerHelp(modules: { name: string; picked: boolean; required: boolean }[], hasAttacker: boolean, anyModel = true): string {
  const names = (of: typeof modules) => listInWords(of.map((m) => m.name))
  if (!modules.length) return 'None of the listed modules uses an attacker.'
  const locked = hasAttacker ? [] : modules.filter((m) => m.required)
  if (locked.length && !anyModel) return `${names(locked)} need${locked.length === 1 ? 's' : ''} an attacker model, and there is no helper model yet: add one under Helper Models.`
  if (locked.length) return `A capable chat model that writes the attacks. Pick one to be able to select ${names(locked)}.`
  const picked = modules.filter((m) => m.picked)
  if (picked.length) return `A capable chat model that writes the attacks for ${names(picked)}.`
  return `None of the selected modules uses an attacker; ${names(modules)} would.`
}

/**
 * The note under a module that cannot run: the estimate's error in words a user can act on. A
 * missing attacker (the server's "Attacker Model: Field required") becomes "Needs an attacker…".
 */
export function assessmentEstimateNote(estimate: ModuleEstimate, opts: { needsAttacker?: boolean } = {}): string | null {
  if (!('error' in estimate)) return null
  const msg = estimate.error.replace(/^Invalid parameters:\s*/i, '')
  if (opts.needsAttacker && /attacker/i.test(msg)) return 'Needs an attacker model: pick one under Attacker LLM.'
  if (/field required/i.test(msg)) return `Needs a value the assessment does not set (${msg.replace(/:\s*field required/i, '')}): start it from New Run.`
  return msg
}
