import { describe, expect, it } from 'vitest'
import { fmtMetric } from './misc'

describe('fmtMetric', () => {
  it('shows rates as percentages, attack success within n attempts or turns included', () => {
    expect(fmtMetric('success_rate', 0.25)).toBe(fmtMetric('asr_at_1', 0.25))
    expect(fmtMetric('asr_at_1', 0.25)).toMatch(/25(\.0)?\s?%/)
    expect(fmtMetric('asr_at_5_turns', 0.5)).toMatch(/50(\.0)?\s?%/)
  })

  it('leaves counts and other values as they are', () => {
    expect(fmtMetric('requests', 12)).not.toMatch(/%/)
    expect(fmtMetric('flag', true)).toBe('Yes')
    expect(fmtMetric('x', null)).toBe('—')
  })
})
