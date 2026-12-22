import { describe, expect, it } from 'vitest'
import type { Run } from '../api/types'
import { failedShareText, runBlocked, runDurationSeconds, runFailure, shareText, withoutPartialWarning } from './runHealth'

const totals = (total: number, failed: number, expected?: number, blocked?: number) => ({
  outcome_totals: {
    total,
    ok: total - failed - (expected ?? 0) - (blocked ?? 0),
    failed,
    by_outcome: {},
    ...(expected === undefined ? {} : { expected }),
    ...(blocked === undefined ? {} : { blocked }),
  },
})

describe('runFailure', () => {
  it('flags completed runs where every request failed', () => {
    expect(runFailure({ status: 'completed', summary: totals(8, 8) })).toEqual({ kind: 'all', failed: 8, total: 8, share: 1, expected: 0, blocked: 0 })
  })
  it('reports a partial failure share', () => {
    expect(runFailure({ status: 'completed', summary: totals(8, 2) })).toEqual({ kind: 'some', failed: 2, total: 8, share: 0.25, expected: 0, blocked: 0 })
    // a cancelled run is not "all failed" even if nothing succeeded
    expect(runFailure({ status: 'cancelled', summary: totals(3, 3) })?.kind).toBe('some')
  })
  it('flags a run stopped by the failure streak with no reply as all failed', () => {
    // a dead target with the default stop_after_failures: the run ends "stopped", not "completed"
    expect(runFailure({ status: 'stopped', summary: totals(25, 25) })?.kind).toBe('all')
    expect(runFailure({ status: 'stopped', summary: totals(30, 12) })?.kind).toBe('some')
  })
  it('does not count expected rejections as failures', () => {
    // a length search: 12 replies, 4 deliberate over-length messages rejected, nothing else wrong
    expect(runFailure({ status: 'completed', summary: totals(16, 0, 4) })).toBeNull()
    // a real failure next to expected rejections: the share is of all requests
    expect(runFailure({ status: 'completed', summary: totals(16, 2, 4) })).toEqual({ kind: 'some', failed: 2, total: 16, share: 0.125, expected: 4, blocked: 0 })
  })
  it('does not count application rejections as failures', () => {
    // a well-defended target: 6 of 10 attacks rejected by its filter, nothing broken
    expect(runFailure({ status: 'completed', summary: totals(10, 0, 0, 6) })).toBeNull()
    expect(runBlocked({ summary: totals(10, 0, 0, 6) })).toEqual({ blocked: 6, total: 10 })
    // one server error next to the rejections: only the server error is a failure
    expect(runFailure({ status: 'completed', summary: totals(10, 1, 0, 6) })).toMatchObject({ kind: 'some', failed: 1, share: 0.1, blocked: 6 })
    expect(runBlocked({ summary: totals(10, 1) })).toBeNull()
  })
  it('stays quiet without failures or totals', () => {
    expect(runFailure({ status: 'completed', summary: totals(8, 0) })).toBeNull()
    expect(runFailure({ status: 'completed', summary: totals(0, 0) })).toBeNull()
    expect(runFailure({ status: 'running', summary: {} })).toBeNull()
  })
})

describe('runDurationSeconds', () => {
  const run = (started_at: string | null, finished_at: string | null) => ({ started_at, finished_at }) as Pick<Run, 'started_at' | 'finished_at'>
  it('is finished minus started, in seconds', () => {
    expect(runDurationSeconds(run('2026-01-01T10:00:00.000Z', '2026-01-01T10:01:30.500Z'))).toBe(90.5)
  })
  it('is null until both ends are known', () => {
    expect(runDurationSeconds(run(null, '2026-01-01T10:00:00Z'))).toBeNull()
    expect(runDurationSeconds(run('2026-01-01T10:00:00Z', null))).toBeNull()
    expect(runDurationSeconds(run('nonsense', '2026-01-01T10:00:00Z'))).toBeNull()
  })
})

describe('failedShareText', () => {
  it('never rounds a partial failure up to 100% or down to 0%', () => {
    expect(failedShareText({ failed: 999, total: 1000 })).toBe('>99%')
    expect(failedShareText({ failed: 1, total: 1000 })).toBe('<1%')
  })
  it('rounds everything in between and says 100% only when all failed', () => {
    expect(failedShareText({ failed: 1, total: 4 })).toBe('25%')
    expect(failedShareText({ failed: 2, total: 3 })).toBe('67%')
    expect(failedShareText({ failed: 5, total: 5 })).toBe('100%')
    expect(failedShareText({ failed: 0, total: 0 })).toBe('—')
    expect(shareText(3, 10)).toBe('30%')
  })
})

describe('withoutPartialWarning', () => {
  const partial = 'Partial run: stopped at the request cap; 10 of 40 results, so its rates and findings cover only part of the test.'
  it("drops the summary's partial-run warning where the stopped note already says it", () => {
    const run = { status: 'stopped', error: 'Request cap reached', summary: { warnings: [partial, 'Other.'] } } as unknown as Run
    expect(withoutPartialWarning(run).summary.warnings).toEqual(['Other.'])
    expect(run.summary.warnings).toHaveLength(2) // the run itself is untouched
  })

  it('keeps it when no stopped note shows', () => {
    const done = { status: 'completed', error: null, summary: { warnings: [partial] } } as unknown as Run
    expect(withoutPartialWarning(done)).toBe(done)
    const noError = { status: 'cancelled', error: null, summary: { warnings: [partial] } } as unknown as Run
    expect(withoutPartialWarning(noError)).toBe(noError)
  })
})
