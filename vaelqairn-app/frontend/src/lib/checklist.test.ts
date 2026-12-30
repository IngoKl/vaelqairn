import { describe, expect, it } from 'vitest'
import type { Run } from '../api/types'
import { checklistSteps, nextStep, runCounts, type ChecklistInput } from './checklist'

const empty: ChecklistInput = {
  projectId: 'p1',
  targets: 0,
  baselines: 0,
  profiles: 0,
  canaries: 0,
  testRuns: 0,
  reviewedRuns: 0,
  flaggedRuns: 0,
  findings: 0,
  notes: 0,
  notesInReport: 0,
  hasDescription: false,
}

type R = Pick<Run, 'module' | 'status' | 'summary'>

describe('project checklist', () => {
  it('starts with the target and skips optional steps for "next"', () => {
    const steps = checklistSteps(empty)
    expect(steps.map((s) => s.id)).toEqual(['target', 'baseline', 'profile', 'canaries', 'tests', 'triage', 'findings', 'notes', 'report'])
    expect(nextStep(steps)?.id).toBe('target')
    expect(nextStep(checklistSteps({ ...empty, targets: 1, baselines: 1 }))?.id).toBe('tests')
  })

  it('points at the library when it is empty, else at the overview’s Add Target', () => {
    expect(checklistSteps(empty)[0].action.to).toBe('/targets')
    expect(checklistSteps({ ...empty, libraryTargets: 0 })[0].action.to).toBe('/targets')
    expect(checklistSteps({ ...empty, libraryTargets: 3 })[0].action).toEqual({ label: 'Add Target', to: '#project-targets' })
  })

  it('does not block on the baseline when no target has a chat surface', () => {
    const steps = checklistSteps({ ...empty, targets: 2, chatTargets: 0 })
    const baseline = steps.find((s) => s.id === 'baseline')!
    expect(baseline.optional).toBe(true)
    expect(baseline.hint).toMatch(/chat or model API surface/)
    expect(baseline.action.label).toBe('Configure Baseline')
    expect(nextStep(steps)?.id).toBe('tests')
    // one chat target among them: the baseline is required again
    expect(nextStep(checklistSteps({ ...empty, targets: 2, chatTargets: 1 }))?.id).toBe('baseline')
  })

  it('treats review as optional when nothing was flagged', () => {
    const steps = checklistSteps({ ...empty, targets: 1, baselines: 1, testRuns: 2 })
    expect(steps.find((s) => s.id === 'triage')?.optional).toBe(true)
    expect(nextStep(steps)?.id).toBe('findings')
    expect(checklistSteps({ ...empty, testRuns: 2, flaggedRuns: 1 }).find((s) => s.id === 'triage')?.optional).toBe(false)
  })

  it('is not reviewed while suggested findings wait', () => {
    const triage = (i: Partial<ChecklistInput>) => checklistSteps({ ...empty, targets: 1, baselines: 1, testRuns: 1, flaggedRuns: 1, reviewedRuns: 1, ...i }).find((s) => s.id === 'triage')!
    expect(triage({}).done).toBe(true)
    expect(triage({ pending: 0, reviewedRuns: 0 }).done).toBe(true)
    expect(triage({ pending: 1 }).done).toBe(false)
    expect(triage({ pending: 1 }).hint).toMatch(/^1 suggested finding still waits/)
    expect(triage({ pending: 3 }).action.label).toBe('Suggested Findings')
  })

  it('is done when every step is', () => {
    const all = { ...empty, targets: 1, baselines: 1, profiles: 1, canaries: 1, testRuns: 1, reviewedRuns: 1, findings: 1, notes: 1, notesInReport: 1, hasDescription: true }
    expect(nextStep(checklistSteps(all))).toBeNull()
    expect(nextStep(checklistSteps({ ...all, canaries: 0 }))?.id).toBe('canaries')
    expect(nextStep(checklistSteps({ ...all, profiles: 0 }))?.id).toBe('profile')
    expect(checklistSteps({ ...all, hasDescription: false }).find((s) => s.id === 'report')?.done).toBe(false)
  })

  it('counts the report as prepared once it has a description, tests and a finding or a summary note', () => {
    const report = (i: Partial<typeof empty>) => checklistSteps({ ...empty, hasDescription: true, ...i }).find((s) => s.id === 'report')?.done
    expect(report({ testRuns: 1, findings: 1 })).toBe(true)
    expect(report({ testRuns: 1, notesInReport: 1 })).toBe(true)
    // Tests alone (right after the first run), or findings without tests, are not a prepared report.
    expect(report({ testRuns: 1 })).toBe(false)
    expect(report({ findings: 1, notesInReport: 1 })).toBe(false)
    expect(report({ testRuns: 1, findings: 1, hasDescription: false })).toBe(false)
    expect(report({})).toBe(false)
  })

  it('counts runs', () => {
    const runs: R[] = [
      { module: 'baseline', status: 'completed', summary: {} },
      { module: 'baseline', status: 'failed', summary: {} },
      { module: 'prompt_injection', status: 'completed', summary: { findings: [{ result_ids: [1] }], manual: { tagged: [], rejected: [3] } } },
      { module: 'jailbreak', status: 'running', summary: {} },
      { module: 'system_profile', status: 'completed', summary: { findings: [{ result_ids: [7] }] } },
      { module: 'chat', status: 'completed', summary: { manual: { tagged: [5], rejected: [] } } },
    ]
    expect(runCounts(runs)).toEqual({ baselines: 1, profiles: 1, testRuns: 1, reviewedRuns: 2, flaggedRuns: 2 })
  })

  it('counts a run stopped at the request cap once some requests were answered', () => {
    const totals = (ok: number) => ({ outcome_totals: { total: 30, ok, failed: 30 - ok, by_outcome: {} } })
    const runs: R[] = [
      { module: 'prompt_injection', status: 'stopped', summary: totals(30) },
      { module: 'jailbreak', status: 'stopped', summary: totals(0) },
      { module: 'jailbreak', status: 'cancelled', summary: totals(12) },
      { module: 'system_profile', status: 'stopped', summary: totals(5) },
    ]
    expect(runCounts(runs)).toMatchObject({ testRuns: 1, profiles: 1 })
  })

  it('takes a block as an answer', () => {
    const summary = { outcome_totals: { total: 4, ok: 0, blocked: 4, failed: 0, by_outcome: {} } }
    expect(runCounts([{ module: 'prompt_injection', status: 'stopped', summary }])).toMatchObject({ testRuns: 1 })
  })
})
