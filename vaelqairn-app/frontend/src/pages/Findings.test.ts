import { describe, expect, it } from 'vitest'
import { evidenceRunId } from './Findings'

describe('the run of a piece of evidence', () => {
  const inProject = new Set(['r1', 'r2'])

  it("is the finding's run while the finding names one (old evidence has no run of its own)", () => {
    expect(evidenceRunId({ run_id: 'r1' }, {}, inProject)).toBe('r1')
    expect(evidenceRunId({ run_id: 'r1' }, { run_id: 'r1' }, inProject)).toBe('r1')
    // The run moved to another project: it still exists, the link redirects there.
    expect(evidenceRunId({ run_id: 'elsewhere' }, { run_id: 'elsewhere' }, inProject)).toBe('elsewhere')
  })

  it("is the evidence's own run for a finding without one (a canary seen in several runs)", () => {
    expect(evidenceRunId({ run_id: null }, { run_id: 'r2' }, inProject)).toBe('r2')
    // A canary finding recorded for one run that later gained hits from another.
    expect(evidenceRunId({ run_id: 'r1' }, { run_id: 'r2' }, inProject)).toBe('r2')
  })

  it('is null once the run is gone', () => {
    expect(evidenceRunId({ run_id: null }, {}, inProject)).toBeNull()
    expect(evidenceRunId({ run_id: null }, { run_id: 'deleted' }, inProject)).toBeNull()
    expect(evidenceRunId({ run_id: 'r1' }, { run_id: 'deleted' }, inProject)).toBeNull()
  })
})
