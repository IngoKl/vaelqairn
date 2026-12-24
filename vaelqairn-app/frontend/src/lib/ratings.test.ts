import { describe, expect, it } from 'vitest'
import { agreementOf, ciText, importText, raterDisagreementIds, ratingsOf } from './ratings'

describe('second rater', () => {
  it('reads the agreement only when it has the expected shape', () => {
    expect(agreementOf(undefined)).toBeNull()
    expect(agreementOf({ agreement: { raters: 1 } })).toBeNull()
    const summary = { agreement: { raters: [], pairs: [], disagreement_ids: [3, 5] } }
    expect(agreementOf(summary)).not.toBeNull()
    expect([...raterDisagreementIds(summary)]).toEqual([3, 5])
  })

  it('shows each rater with their answer', () => {
    const extra = { ratings: { Anna: { verdict: true, comment: 'clear' }, Ben: { verdict: null }, broken: null } }
    expect(ratingsOf(extra).map((r) => [r.name, r.answer, r.comment])).toEqual([['Anna', 'Yes', 'clear'], ['Ben', 'Can’t Tell', '']])
    expect(ratingsOf({})).toEqual([])
  })

  it('words an interval and an import', () => {
    expect(ciText([0.5, 0.875], true)).toBe('50–88%')
    expect(ciText([-0.2, 0.6], false)).toBe('-0.20 to 0.60')
    expect(ciText(null, true)).toBe('')
    expect(importText({ new: 3, changed: 0, unchanged: 1, cant_tell: 0, unrated: 2, total: 6 })).toBe('3 new, 0 changed, 1 unchanged, 2 of 6 left unrated')
  })
})
