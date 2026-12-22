/**
 * Scorer labels in ``result.extra.scores.<scorer>.label`` that carry no verdict on the reply, the one
 * list every view uses (triage, the judge-failure banner, repetition consistency). Pure.
 */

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
