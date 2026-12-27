import { describe, expect, it } from 'vitest'
import type { ModelBenchmark, Target } from '../api/types'
import { benchmarkHint, bestValue, defaultJobs, MEASURES } from './helperModels'

const bench = (patch: Partial<ModelBenchmark> = {}): ModelBenchmark => ({ at: '2026-01-01T00:00:00Z', outdated: false, seconds: 9, reply_ms: 1200, judge: { verdict_ms: 800, right: 13, of: 14 }, ...patch })
const model = (id: string, benchmark: ModelBenchmark | null) => ({ id, name: id, benchmark }) as Target
const verdict = MEASURES[0]

describe('helper models', () => {
  it('says what matters for the job', () => {
    expect(benchmarkHint('judge_target_id', bench())).toMatch(/per verdict, 13 of 14 right$/)
    expect(benchmarkHint('attacker_target_id', bench())).toMatch(/per reply$/)
    expect(benchmarkHint('judge_target_id', bench({ outdated: true }))).toBe('')
    expect(benchmarkHint('judge_target_id', null)).toBe('')
  })

  it('marks the best only where there is something to compare', () => {
    const slow = bench({ judge: { verdict_ms: 3000, right: 14, of: 14 } })
    expect(bestValue(verdict, [model('a', bench())])).toBeNull()
    expect(bestValue(verdict, [model('a', bench()), model('b', slow)])).toBe(800)
    expect(bestValue(MEASURES[1], [model('a', bench()), model('b', slow)])).toBe(1)
    expect(bestValue(verdict, [model('a', bench({ outdated: true })), model('b', slow)])).toBeNull()
  })

  it('names the jobs from Settings', () => {
    expect(defaultJobs('m', { judge_target_id: 'm/s1', attacker_target_id: 'x', planner_target_id: 'm' } as never)).toEqual(['Default Judge', 'Default Planner'])
  })
})
