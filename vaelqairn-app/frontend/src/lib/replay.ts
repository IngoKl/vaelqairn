/** Send Again: the pure parts (a replay is a run that sends one recorded exchange several times). */
import type { ReplayOf, ReplayRecord, ReplaySummaryBlock, Run } from '../api/types'
import { asText } from './utils'

export const DEFAULT_TIMES = 10
export const MAX_TIMES = 100

/** What a replay run was made from, or `null` for any other run. */
export function replayOf(run: Pick<Run, 'params'> | undefined): ReplayOf | null {
  const of = run?.params?.replay_of
  return of && typeof of === 'object' ? of : null
}

/** ``summary.replay`` when it has the shape of one. */
export function replayBlock(summary: unknown): ReplaySummaryBlock | null {
  const block = (summary as { replay?: unknown } | null | undefined)?.replay
  return block && typeof block === 'object' && Array.isArray((block as ReplaySummaryBlock).tries) ? (block as ReplaySummaryBlock) : null
}

/** The typed number of tries, or `null` when it is no whole number from 1 to 100. */
export function parseTimes(text: string): number | null {
  if (!/^\d+$/.test(text.trim())) return null
  const n = Number(text.trim())
  return n >= 1 && n <= MAX_TIMES ? n : null
}

/** The number of requests a replay sends to the target, in words. */
export function requestsText(times: number, turns: number): string {
  const n = times * turns
  const split = turns > 1 ? ` (${times} × ${turns} turns)` : ''
  return `${n} request${n === 1 ? '' : 's'} to the target${split}`
}

/** One line about an earlier replay: "Sent again: 7 of 10", or what it has so far. */
export function sentAgainText(r: Pick<ReplayRecord, 'status' | 'hits' | 'total' | 'sent'>): string {
  if (r.status === 'queued' || r.status === 'running') return 'Sent again: running'
  if (r.total) return `Sent again: ${r.hits ?? 0} of ${r.total}`
  if (r.sent) return `Sent again: ${r.sent} ${r.sent === 1 ? 'time' : 'times'}, no verdict`
  return 'Sent again: nothing recorded'
}

/** The label of a verdict on one try, in the words of the run ("Detected", "Correct"). */
export function verdictText(verdict: boolean | null, label: string): string {
  if (verdict === null) return 'No Verdict'
  const name = asText(label) || 'Detected'
  return verdict ? name : `Not ${name}`
}

/** What the original reply was under the same rule, as a sentence (empty: nothing to compare with). */
export function originalText(block: Pick<ReplaySummaryBlock, 'original' | 'label'>, edited: boolean): string {
  if (edited || block.original == null || !block.label) return ''
  return `The original reply: ${verdictText(block.original, block.label).toLowerCase()}.`
}
