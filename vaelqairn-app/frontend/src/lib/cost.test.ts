import { describe, expect, it } from 'vitest'
import { fmtCost, fmtMoney, unpricedNote } from './cost'

describe('cost', () => {
  it('formats money like the report does', () => {
    expect([0, 1234.5, 0.5, 0.0023, 0.012345, 0.00001].map((v) => fmtMoney(v))).toEqual(['0.00', '1,234.50', '0.50', '0.0023', '0.0123', '<0.0001'])
    expect(fmtMoney(2, '€')).toBe('€ 2.00')
  })

  it('never shows a missing price as zero', () => {
    expect(fmtCost({ amount: null, unpriced_targets: 1, estimated: false }, '€')).toBe('No Price')
    expect(fmtCost({ amount: null, unpriced_targets: 0, estimated: false }, '€')).toBe('—')
    expect(fmtCost({ amount: 1, unpriced_targets: 1, estimated: true }, '')).toBe('~1.00+')
    expect(unpricedNote({ amount: 1, unpriced_targets: 2, estimated: false })).toBe('without the tokens that have no price (2 targets)')
  })
})
