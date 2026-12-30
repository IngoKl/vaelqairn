import { describe, expect, it } from 'vitest'
import { fmtMetric } from './metrics'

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

  it('formats a metric by its key', () => {
    expect(fmtMetric('latency_p50_ms', 1234.4)).toBe('1234 ms')
    expect(fmtMetric('exact_match_rate', 0)).toBe('0.0%')
    expect(fmtMetric('error_rate', 0.25)).toBe('25.0%')
    expect(fmtMetric('baseline_success_rate', 0.6667)).toBe('66.7%')
    expect(fmtMetric('ramp_max_clean_rate', 0.5)).toBe('0.50')
    expect(fmtMetric('streaming', true)).toBe('Yes')
    expect(fmtMetric('max_accepted_length', null)).toBe('—')
  })

  it('shows counts named "unscored" as numbers, not percentages', () => {
    expect(fmtMetric('unscored', 1)).toBe('1')
    expect(fmtMetric('control_accuracy', 1)).toBe('100.0%')
    expect(fmtMetric('largest_gap', -0.5)).toBe('-50.0 pp')
    expect(fmtMetric('uplift', 0.123)).toBe('+12.3 pp')
  })
})
