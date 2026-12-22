/** Pure helpers for the Run Assessment dialog. */

/** One module's estimate in the assessment: its request count and warnings, or why it cannot run. */
export type ModuleEstimate = { requests: number; warnings: string[] } | { error: string }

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
