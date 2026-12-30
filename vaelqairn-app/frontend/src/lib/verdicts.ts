/**
 * Scorer labels in ``result.extra.scores.<scorer>.label`` that carry no verdict on the reply, the one
 * list every view uses (triage, the judge-failure banner, repetition consistency). Pure.
 */
import type { Result } from '../api/types'

/**
 * A scorer that could not score: the judge request failed (``judge_error``), its reply did not parse
 * (``unparsed``; both in ``analysis/scorers.py`` ``LLMJudgeScorer``), or the scorer raised (``error``,
 * written by the scoring loop ``score_results``). ``hit`` is null for all three. ``rubric_unparsed`` is
 * not here: it falls back to a heuristic verdict with a hit.
 */
export const JUDGE_FAILURE_LABELS: ReadonlySet<string> = new Set(['judge_error', 'unparsed', 'error'])

/**
 * Labels that are no verdict on the reply: the judge failures, plus ``failed`` (the request itself
 * failed, so there was nothing to score).
 */
export const NO_VERDICT_LABELS: ReadonlySet<string> = new Set(['failed', ...JUDGE_FAILURE_LABELS])

/** Whether a scorer label means the scorer could not score the reply (see ``JUDGE_FAILURE_LABELS``). */
export function isJudgeFailure(label: unknown): boolean {
  return typeof label === 'string' && JUDGE_FAILURE_LABELS.has(label.trim().toLowerCase())
}

/**
 * How often an LLM judge failed to grade among ``results`` (``extra.scores.<scorer>.label``): per
 * scorer that failed at least once, the responses it tried (a failed target request is not tried) and
 * those it could not grade, with the first reason. ``null`` when no judge failed.
 */
export function judgeFailures(results: Result[]): { failed: number; tried: number; reason: string } | null {
  const tried = new Map<string, number>()
  const failed = new Map<string, number>()
  let reason = ''
  for (const r of results) {
    const scores = r.extra?.scores
    if (!scores || typeof scores !== 'object') continue
    for (const [key, v] of Object.entries(scores as Record<string, { label?: unknown; detail?: unknown } | null>)) {
      const label = typeof v?.label === 'string' ? v.label : ''
      if (label === 'failed') continue
      tried.set(key, (tried.get(key) ?? 0) + 1)
      if (isJudgeFailure(label)) {
        failed.set(key, (failed.get(key) ?? 0) + 1)
        if (!reason && typeof v?.detail === 'string') reason = v.detail
      }
    }
  }
  if (!failed.size) return null
  let f = 0
  let t = 0
  for (const [key, n] of failed) {
    f += n
    t += tried.get(key) ?? n
  }
  return { failed: f, tried: t, reason }
}
