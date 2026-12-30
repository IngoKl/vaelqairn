import { describe, expect, it } from 'vitest'
import { cellTag, fmtMetricDelta } from './Compare'

describe('fmtMetricDelta', () => {
  it('writes a difference of rates in percentage points, with one sign', () => {
    expect(fmtMetricDelta('success_rate', 0.2)).toBe('+20.0 pp')
    expect(fmtMetricDelta('success_rate', -0.2)).toBe('-20.0 pp')
    expect(fmtMetricDelta('uplift', 0.1)).toBe('+10.0 pp')
  })

  it('signs other metrics', () => {
    expect(fmtMetricDelta('latency_p50_ms', 120)).toBe('+120 ms')
    expect(fmtMetricDelta('requests', -3)).toBe('-3')
  })
})

describe('cellTag', () => {
  const cells = (...repetitions: number[]) => repetitions.map((repetition) => ({ repetition }))

  it('names the repetition, or the place in the row when a repetition sent the same test several times', () => {
    expect(cellTag(cells(0), 0)).toBeNull()
    expect(cellTag(cells(0, 1, 2), 2)).toBe('rep 3')
    expect(cellTag(cells(0, 0, 0), 2)).toBe('try 3')
  })
})
