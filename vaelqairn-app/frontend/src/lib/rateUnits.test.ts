import { describe, expect, it } from 'vitest'
import { asRateUnit, fmtRate, RATE_UNITS, withRateOverride } from './rateUnits'

describe('rate units', () => {
  it('offers second, minute and hour', () => {
    expect(RATE_UNITS.map((u) => u.value)).toEqual(['second', 'minute', 'hour'])
  })

  it('reads a select value as a unit, with a fallback for anything else', () => {
    expect(asRateUnit('hour', null)).toBe('hour')
    expect(asRateUnit('', null)).toBeNull()
    expect(asRateUnit('day', 'second')).toBe('second')
  })

  it('formats a rate briefly', () => {
    expect(fmtRate(30, 'minute')).toBe('30/min')
    expect(fmtRate(100, 'hour')).toBe('100/h')
    expect(fmtRate(2, 'second')).toBe('2/s')
    expect(fmtRate(0, 'second')).toBe('no rate limit')
    expect(fmtRate(null, null)).toBe('no rate limit')
  })
})

describe('rate override', () => {
  it('sends a unit only together with a rate', () => {
    expect(withRateOverride({ rate_limit: 30, rate_unit: 'minute' as const })).toEqual({ rate_limit: 30, rate_unit: 'minute' })
    expect(withRateOverride({ rate_limit: null, rate_unit: 'minute' as const, max_retries: 2 })).toEqual({ rate_limit: null, max_retries: 2 })
    expect(withRateOverride({ rate_unit: 'hour' as const })).toEqual({})
    const plain: { max_retries: number; rate_limit?: number | null } = { max_retries: 1 }
    expect(withRateOverride(plain)).toBe(plain)
  })

  it('keeps a rate of 0 (it disables the limit) with its unit', () => {
    expect(withRateOverride({ rate_limit: 0, rate_unit: 'second' as const })).toEqual({ rate_limit: 0, rate_unit: 'second' })
  })
})
