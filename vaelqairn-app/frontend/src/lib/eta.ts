/** How long a running run still needs, from its average pace since it started. */
import type { Run } from '../api/types'

/** Results and seconds before the pace means anything: the first replies often include a model loading. */
const MIN_DONE = 5
const MIN_ELAPSED_S = 15

/** Seconds left (``null`` while it can't be said). Time since the last result counts, so a stall raises it. */
export function secondsLeft(run: Pick<Run, 'status' | 'started_at' | 'progress_done' | 'progress_total'>, now: number): number | null {
  const { progress_done: done, progress_total: total } = run
  if (run.status !== 'running' || !run.started_at || done < MIN_DONE || done >= total) return null
  const elapsed = (now - Date.parse(run.started_at)) / 1000
  return elapsed >= MIN_ELAPSED_S ? (elapsed / done) * (total - done) : null
}

/**
 * "about 4 min left": whole minutes, so it doesn't jump with every result. ``upperBound``: the run may
 * stop early (the launch estimate said so), so the total is the most it sends.
 */
export function timeLeftText(seconds: number, upperBound = false): string {
  const minutes = Math.round(seconds / 60)
  const lead = upperBound ? 'at most ' : ''
  if (seconds < 60) return 'under a minute left'
  if (minutes < 90) return `${lead || 'about '}${minutes} min left`
  return `${lead || 'about '}${Math.floor(minutes / 60)} h ${minutes % 60} min left`
}
