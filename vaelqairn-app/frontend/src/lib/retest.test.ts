import { describe, expect, it } from 'vitest'
import type { Retest } from '../api/types'
import { canMarkFixed, openForRetest, retestSummary, pendingRetestRuns, planWarnings, retestTitle, stillRunning } from './retest'

const result = (outcome: Retest['outcome'], when = '2026-12-23T10:00:00+00:00'): Retest => ({ outcome, checks: outcome ? [{ run_id: 'r', run_name: 'r', when, outcome, text: '' }] : [], methods: 1, rerun_ids: ['a'], requests: 1 })

describe('retesting open findings', () => {
  it('covers open and confirmed findings only', () => {
    const all = (['open', 'confirmed', 'accepted_risk', 'fixed', 'false_positive'] as const).map((status) => ({ status }))
    expect(openForRetest(all).map((f) => f.status)).toEqual(['open', 'confirmed'])
  })

  it('offers Mark as Fixed only for an open finding that was not reproduced', () => {
    expect(canMarkFixed({ status: 'open' }, result('not_reproduced'))).toBe(true)
    expect(canMarkFixed({ status: 'fixed' }, result('not_reproduced'))).toBe(false)
    for (const outcome of ['inconclusive', 'running', 'reproduced', null] as const) expect(canMarkFixed({ status: 'open' }, result(outcome))).toBe(false)
  })

  it('counts each outcome, leaving out false positives and findings never retested', () => {
    const findings = [
      { id: 'a', status: 'open' as const },
      { id: 'b', status: 'fixed' as const },
      { id: 'c', status: 'open' as const },
      { id: 'd', status: 'false_positive' as const },
      { id: 'e', status: 'open' as const },
    ]
    const summary = retestSummary(findings, { a: result('reproduced'), b: result('not_reproduced', '2026-12-24T10:00:00+00:00'), c: result('inconclusive'), d: result('reproduced'), e: result(null) })
    expect(summary?.counts.map((c) => c.label)).toEqual(['1 still reproduces', '1 not reproduced', '1 inconclusive'])
    expect(retestTitle(summary?.latest ?? null)).toBe('Retest of December 24')
    expect(retestSummary(findings, {})).toBeNull()
  })
})

it('counts a retest as running while any of its runs is, even once one has reproduced it', () => {
  const both = result('reproduced')
  both.checks.push({ run_id: 's', run_name: 's', when: null, outcome: 'running', text: '' })
  expect(stillRunning(both)).toBe(true)
  expect(stillRunning(result('reproduced'))).toBe(false)
})

it('lists each launch warning once, with the runs it applies to', () => {
  const run = (name: string, warnings: string[]) => ({ of_run_id: name, name, module: 'm', target_name: 't', requests: 1, findings: 1, warnings })
  expect(planWarnings([run('a', ['x', 'y']), run('b', ['x'])])).toEqual([{ text: 'x', runs: ['a', 'b'] }, { text: 'y', runs: ['a'] }])
})

it('cancels the queue from its end, each run once', () => {
  const running = (run_id: string, when: string): Retest => ({ ...result('running'), checks: [{ run_id, run_name: run_id, when, outcome: 'running', text: '' }] })
  expect(pendingRetestRuns({ a: running('first', '2026-12-23T10:00:00'), b: running('second', '2026-12-23T10:00:01'), c: running('first', '2026-12-23T10:00:00'), d: result('reproduced') })).toEqual(['second', 'first'])
})
