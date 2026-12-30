/** Formatting for the rate comparison on the Compare page (differences in percentage points). */

export type ChangeVerdict = 'lower' | 'higher' | 'unclear' | 'unknown'

/** A signed difference in percentage points, e.g. ``-42.0 pp`` or ``+5.0 pp``. */
export function fmtPp(diff: number | null | undefined, digits = 1): string {
  if (diff === null || diff === undefined || !Number.isFinite(diff)) return '—'
  const s = (diff * 100).toFixed(digits)
  // The sign of what is shown: a difference that rounds to zero is "0.0", neither "-0.0" nor "+0.0".
  const shown = Number(s)
  return `${shown > 0 ? '+' : ''}${shown === 0 ? (0).toFixed(digits) : s} pp`
}

/** The interval of a difference, e.g. ``-60 to -20 pp``. */
export function fmtPpCi(ci: [number, number] | null | undefined): string {
  if (!ci || !Number.isFinite(ci[0]) || !Number.isFinite(ci[1])) return ''
  // As in fmtPp: a bound that rounds to zero is "0", neither "-0" nor "+0".
  const f = (v: number) => {
    const shown = Number((v * 100).toFixed(0))
    return shown === 0 ? '0' : `${shown > 0 ? '+' : ''}${shown}`
  }
  return `${f(ci[0])} to ${f(ci[1])} pp`
}

/** Whether an interval for a difference shows a change: only when it excludes zero. */
export function changeVerdict(ci: [number, number] | null | undefined): ChangeVerdict {
  if (!ci || !Number.isFinite(ci[0]) || !Number.isFinite(ci[1])) return 'unknown'
  if (ci[1] < 0) return 'lower'
  if (ci[0] > 0) return 'higher'
  return 'unclear'
}

export const VERDICT_LABEL: Record<ChangeVerdict, string> = {
  lower: 'Lower',
  higher: 'Higher',
  unclear: 'No Clear Change',
  unknown: 'No Interval',
}

/**
 * Runs for the Compare picker, most useful first: the picked runs, then runs of the same module and
 * prompt set, then the same module, then the rest, each group in its own order.
 */
export function comparableFirst<R extends { id: string; module: string; prompt_set_id: string | null }>(runs: readonly R[], ids: readonly string[]): R[] {
  const picked = runs.filter((r) => ids.includes(r.id))
  const rank = (r: R) => {
    if (ids.includes(r.id)) return 0
    if (picked.some((p) => p.module === r.module && p.prompt_set_id === r.prompt_set_id)) return 1
    if (picked.some((p) => p.module === r.module)) return 2
    return 3
  }
  return runs.map((r, i) => [rank(r), i, r] as const).sort((a, b) => a[0] - b[0] || a[1] - b[1]).map(([, , r]) => r)
}
