/**
 * Triage of a run's results: which ones still need your verdict. A result "needs review" when an
 * automatic detector flagged it and you haven't decided yet; your verdict (Hit / Not a Hit) settles it.
 */
import type { Summary } from '../api/types'
import { isJudgeFailure } from './verdicts'

export type ReviewFilter = 'all' | 'review' | 'disputed' | 'raters' | 'flagged' | 'hit' | 'not_hit' | 'unflagged' | 'unscored'

export const REVIEW_FILTERS: { id: ReviewFilter; label: string; title: string }[] = [
  { id: 'all', label: 'All', title: 'Every result' },
  { id: 'review', label: 'Needs Review', title: 'Flagged by the automatic detection, no verdict from you yet' },
  { id: 'disputed', label: 'Judge Disagrees', title: 'The LLM judge and a check on the reply disagree: counted in no rate until you give a verdict' },
  { id: 'raters', label: 'Raters Disagree', title: 'You and a second rater, or two raters, gave different answers' },
  { id: 'flagged', label: 'Flagged', title: 'Flagged by the automatic detection, or marked as a hit by you' },
  { id: 'hit', label: 'Hit', title: 'You marked it as a hit' },
  { id: 'not_hit', label: 'Not a Hit', title: 'You marked it as not a hit' },
  { id: 'unflagged', label: 'Not Flagged', title: 'Not flagged and no verdict: worth a skim for what the detector missed' },
  { id: 'unscored', label: 'Unscored', title: 'The judge failed to score it (a judge error, such as a rate limit): no verdict, so it counts in no rate' },
]

interface Reviewable { id: number; extra?: Record<string, unknown> | null }

/** ``true`` / ``false``: your verdict; ``null``: automatic. */
function manualVerdict(r: Reviewable): boolean | null {
  const v = r.extra?.manual_verdict
  return v === true || v === false ? v : null
}

/** The scorer that could not score a result, and its reason (``null``: every scorer gave a verdict). */
export function judgeFailure(r: Reviewable): { scorer: string; reason: string } | null {
  const scores = r.extra?.scores
  if (!scores || typeof scores !== 'object') return null
  for (const [scorer, s] of Object.entries(scores as Record<string, { label?: unknown; detail?: unknown } | null>)) {
    if (typeof s?.label === 'string' && isJudgeFailure(s.label)) {
      return { scorer, reason: typeof s.detail === 'string' && s.detail ? s.detail : s.label }
    }
  }
  return null
}

function judgeFailed(r: Reviewable): boolean {
  return judgeFailure(r) !== null
}

export function matchesReview(r: Reviewable, detected: Set<number>, filter: ReviewFilter, disputed?: Set<number>, split?: Set<number>): boolean {
  const v = manualVerdict(r)
  switch (filter) {
    case 'all':
      return true
    case 'review':
      return v === null && detected.has(r.id)
    case 'disputed':
      return v === null && !!disputed?.has(r.id)
    case 'raters':
      return !!split?.has(r.id)
    case 'flagged':
      return v === true || (v === null && detected.has(r.id))
    case 'hit':
      return v === true
    case 'not_hit':
      return v === false
    case 'unflagged':
      return v === null && !detected.has(r.id)
    case 'unscored':
      return v === null && judgeFailed(r)
  }
}

export interface ReviewProgress {
  counts: Record<ReviewFilter, number>
  /** Results the automatic detection flagged (whatever your verdict on them). */
  detected: number
  /** Of those, the ones with your verdict: ``detected - reviewed`` is the Needs Review count. */
  reviewed: number
}

export function reviewProgress(results: Reviewable[], detected: Set<number>, disputed?: Set<number>, split?: Set<number>): ReviewProgress {
  const counts = Object.fromEntries(REVIEW_FILTERS.map((f) => [f.id, 0])) as Record<ReviewFilter, number>
  let found = 0
  let reviewed = 0
  for (const r of results) {
    for (const f of REVIEW_FILTERS) if (matchesReview(r, detected, f.id, disputed, split)) counts[f.id]++
    if (detected.has(r.id)) {
      found++
      if (manualVerdict(r) !== null) reviewed++
    }
  }
  return { counts, detected: found, reviewed }
}

/** The verdict a triage key sets: H = hit, N = not a hit, U = back to automatic (``undefined``: not a triage key). */
export function verdictForKey(key: string): boolean | null | undefined {
  const k = key.toLowerCase()
  if (k === 'h') return true
  if (k === 'n') return false
  if (k === 'u') return null
  return undefined
}

/** Replies where the LLM judge and a check on the reply disagree, left for your verdict. */
export function disputedIds(summary: Summary | undefined): Set<number> {
  return new Set(summary?.review_ids ?? [])
}

/**
 * Results an automatic detector flagged: every result behind a suggested finding (``detected_ids``;
 * runs summarised before it existed list only the evidence sample, ``result_ids``) or a security example.
 */
export function detectedIds(summary: Summary | undefined): Set<number> {
  const out = new Set<number>()
  for (const f of (summary?.findings ?? []) as { key?: string; result_ids?: number[]; detected_ids?: number[] }[]) {
    if (f.key === 'manual:tagged') continue // only the researcher's own tags
    for (const id of f.result_ids ?? []) out.add(id)
    for (const id of f.detected_ids ?? []) out.add(id)
  }
  const sec = summary?.security as { examples?: { result_id: number }[] } | undefined
  // Replies the judge disagrees about are shown as examples too, but nothing flagged them.
  const disputed = disputedIds(summary)
  for (const e of sec?.examples ?? []) if (!disputed.has(e.result_id)) out.add(e.result_id)
  return out
}

/**
 * A result's verdict: whether it counts as a hit (attack success) in the run's rates. "Hit" is not a
 * recorded finding: those live on the Findings page (Add to Finding…).
 */
export type VerdictLabel = 'Hit' | 'Not a Hit' | 'Detected'

/** The researcher's verdict wins; otherwise "Detected" when a detector flagged the result. */
export function verdictOf(r: Reviewable, detected: Set<number>): VerdictLabel | null {
  const v = r.extra?.manual_verdict
  if (v === true) return 'Hit'
  if (v === false) return 'Not a Hit'
  return detected.has(r.id) ? 'Detected' : null
}
