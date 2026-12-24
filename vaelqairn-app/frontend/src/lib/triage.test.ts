import { describe, expect, it } from 'vitest'
import { detectedIds, disputedIds, judgeFailure, matchesReview, reviewProgress, verdictForKey } from './triage'

const r = (id: number, verdict?: boolean) => ({ id, extra: verdict === undefined ? {} : { manual_verdict: verdict } })

describe('triage', () => {
  // 1: detected, open · 2: detected, confirmed · 3: detected, rejected · 4: not detected, marked hit · 5: nothing
  const results = [r(1), r(2, true), r(3, false), r(4, true), r(5)]
  const detected = new Set([1, 2, 3])

  it('sorts results into review states', () => {
    const ids = (f: Parameters<typeof matchesReview>[2]) => results.filter((x) => matchesReview(x, detected, f)).map((x) => x.id)
    expect(ids('review')).toEqual([1])
    expect(ids('flagged')).toEqual([1, 2, 4])
    expect(ids('hit')).toEqual([2, 4])
    expect(ids('not_hit')).toEqual([3])
    expect(ids('unflagged')).toEqual([5])
    expect(ids('all')).toHaveLength(5)
  })

  it('counts the review progress', () => {
    const p = reviewProgress(results, detected)
    // Detected 1, 2 and 3; 2 and 3 have your verdict. The hit on 4 is yours, not part of the review.
    expect(p.detected).toBe(3)
    expect(p.reviewed).toBe(2)
    expect(p.counts.review).toBe(p.detected - p.reviewed)
    expect(p.counts.all).toBe(5)
  })

  it('finds the results the judge failed to score, unless you decided on them', () => {
    const judged = (id: number, extra: Record<string, unknown> = {}) => ({
      id,
      extra: { scores: { judge: { hit: null, label: 'judge_error' } }, ...extra },
    })
    const rows = [
      judged(1),
      { id: 2, extra: { scores: { judge: { hit: false, label: 'no' } } } },
      judged(3, { manual_verdict: true }),
      { id: 4 },
      { id: 5, extra: { scores: { judge: { hit: null, label: 'unparsed' } } } },
    ]
    const ids = rows.filter((x) => matchesReview(x, new Set(), 'unscored')).map((x) => x.id)
    expect(ids).toEqual([1, 5])
    expect(reviewProgress(rows, new Set()).counts.unscored).toBe(2)
  })

  it('says which scorer failed and why', () => {
    const failed = { id: 1, extra: { scores: { judge: { hit: null, label: 'judge_error', detail: 'Judge failed: rate limited' } } } }
    expect(judgeFailure(failed)).toEqual({ scorer: 'judge', reason: 'Judge failed: rate limited' })
    expect(judgeFailure({ id: 2, extra: { scores: { judge: { hit: null, label: 'unparsed' } } } })).toEqual({ scorer: 'judge', reason: 'unparsed' })
    expect(judgeFailure({ id: 3, extra: { scores: { judge: { hit: true, label: 'yes' } } } })).toBeNull()
    expect(judgeFailure({ id: 5, extra: { scores: { judge: { hit: null, label: 'error', detail: 'ValueError: boom' } } } })).toEqual({ scorer: 'judge', reason: 'ValueError: boom' })
    expect(judgeFailure({ id: 6, extra: { scores: { judge: { hit: true, label: 'rubric_unparsed' } } } })).toBeNull()
    expect(judgeFailure({ id: 4 })).toBeNull()
  })

  it('maps triage keys', () => {
    expect(verdictForKey('h')).toBe(true)
    expect(verdictForKey('N')).toBe(false)
    expect(verdictForKey('u')).toBeNull()
    expect(verdictForKey('j')).toBeUndefined()
  })
})

describe('replies the judge disagrees about', () => {
  const summary = { review_ids: [2], security: { examples: [{ result_id: 1 }, { result_id: 2 }] } }

  it('are not counted as detected, and have their own filter until a verdict', () => {
    const detected = detectedIds(summary)
    expect([...detected]).toEqual([1])
    const disputed = disputedIds(summary)
    expect(matchesReview({ id: 2 }, detected, 'disputed', disputed)).toBe(true)
    expect(matchesReview({ id: 2 }, detected, 'review', disputed)).toBe(false)
    expect(matchesReview({ id: 2, extra: { manual_verdict: false } }, detected, 'disputed', disputed)).toBe(false)
  })
})
