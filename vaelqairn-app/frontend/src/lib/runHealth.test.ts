import { describe, expect, it } from 'vitest'
import type { Run } from '../api/types'
import { allRejected, failedShareText, mixedScoring, otherScoring, outcomeChips, resultWarnings, runBlocked, runDurationSeconds, runFailure, shareText, withoutPartialWarning } from './runHealth'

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

describe('the version that summarised a run', () => {
  const run = (scored_with?: string, module = 'jailbreak') => ({ module, summary: { outcome_totals: totals(1, 0).outcome_totals, scored_with } })

  it('is named only when its rules are not the current ones', () => {
    expect(otherScoring(run('0.2.0'), '0.2.0')).toBeNull()
    expect(otherScoring(run('0.1.0'), '0.2.0')).toBe('version 0.1.0')
    expect(otherScoring(run(), '0.2.0')).toBe('an earlier version')
    expect(otherScoring(run('0.1.0'), undefined)).toBeNull()
  })

  it('says nothing about a chat or a run without a summary', () => {
    expect(otherScoring(run('0.1.0', 'chat'), '0.2.0')).toBeNull()
    expect(otherScoring({ module: 'jailbreak', summary: {} }, '0.2.0')).toBeNull()
  })

  it('is a caveat for a comparison of runs scored by different ones', () => {
    expect(mixedScoring([run('0.2.0'), run('0.2.0')])).toBeNull()
    expect(mixedScoring([run('0.2.0'), run(), run('0.2.0', 'chat')])).toBe('an earlier version and version 0.2.0')
  })
})

describe('resultWarnings', () => {
  it('leaves out launch estimate notes and keeps what limits the results', () => {
    const skipped = 'This target has no second account, so the Second Account scope is skipped.'
    const weaker = 'Steering and reporting use the same judge.'
    expect(resultWarnings(['The estimate includes one judge request per attempt.', skipped, 'Each conversation sends up to 8 turns.', weaker, ' '])).toEqual([skipped, weaker])
    expect(resultWarnings(undefined)).toEqual([])
  })
})

describe('allRejected', () => {
  it('holds only when every request was rejected by the application', () => {
    expect(allRejected([{ outcome: 'app_error' }, { outcome: 'app_error' }])).toBe(true)
    expect(allRejected([{ outcome: 'app_error' }, { outcome: 'timeout' }])).toBe(false)
    expect(allRejected([])).toBe(false)
  })
})

describe('outcomeChips', () => {
  it('tells rejections by the application from failures', () => {
    expect(outcomeChips({ total: 22, failed: 1, blocked: 6 })?.map((c) => `${c.label} ${c.count}`)).toEqual(['OK 15', 'Blocked 6', 'Failed 1'])
  })
  it('leaves the recorded outcomes when nothing was rejected', () => {
    expect(outcomeChips({ total: 3, failed: 3 })).toBeNull()
    expect(outcomeChips(undefined)).toBeNull()
  })
})
