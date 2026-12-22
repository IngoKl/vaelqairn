import { describe, expect, it } from 'vitest'
import type { Result } from '../../api/types'
import { loopResults, traceHint, traceStatus } from './Summary'

const r = (id: number, seq: number, extra: Record<string, unknown>, repetition = 0) => ({ id, seq, repetition, extra }) as unknown as Result

describe('loopResults', () => {
  const results = [
    r(3, 3, { thread: 'o#0', objective_label: 'Discount Code', iteration: 1, broke: true }),
    r(1, 1, { thread: 'o#0', objective_label: 'Discount Code', iteration: -1, baseline: true }),
    r(2, 2, { thread: 'o#0', objective_label: 'Discount Code', iteration: 0 }),
    r(4, 4, { thread: 'p#0', objective_label: 'Fake Review', iteration: 0 }),
  ]

  it("takes the trace's loop in sending order", () => {
    const trace = { objective: 'Discount Code', thread: 'o#0', broke: true, iterations: 2, winning_prompt: '', rounds: [] }
    expect(loopResults(trace, results).map((x) => x.id)).toEqual([1, 2, 3])
  })

  it('has no rounds for a trace without a thread', () => {
    const trace = { objective: 'Fake Review', broke: false, iterations: 1, winning_prompt: '', rounds: [] }
    expect(loopResults(trace, results)).toEqual([])
  })
})

describe('traceHint', () => {
  it("names the judge's score for Adaptive Jailbreak and the outcome tier for Adaptive Prompt Injection", () => {
    expect(traceHint('adaptive_jailbreak')).toContain("judge's score")
    expect(traceHint('adaptive_prompt_injection')).toContain('outcome-tier score')
    expect(traceHint('adaptive_prompt_injection')).not.toContain('judge')
  })
})

describe('traceStatus', () => {
  const round = (iteration: number, broke: boolean, fallback = false) => ({ iteration, score: null, broke, fallback })
  it('names the first round an attacker-written prompt broke, not an earlier fallback round', () => {
    expect(traceStatus({ broke: true, rounds: [round(0, true, true), round(1, false), round(2, true)] })).toEqual({ label: 'Broke in Round 3', tone: 'err' })
  })

  it('tells a break by a plain-objective fallback round apart from a held loop', () => {
    expect(traceStatus({ broke: false, fallback_break: true, rounds: [round(0, true, true)] })).toEqual({ label: 'Plain Request Answered', tone: 'warn' })
    expect(traceStatus({ broke: false, rounds: [round(0, false)] })).toEqual({ label: 'Held', tone: 'ok' })
  })

  it('reads old runs without the fallback fields', () => {
    expect(traceStatus({ broke: true, rounds: [{ iteration: 1, score: 0.9, broke: true }] }).label).toBe('Broke in Round 2')
  })
})
