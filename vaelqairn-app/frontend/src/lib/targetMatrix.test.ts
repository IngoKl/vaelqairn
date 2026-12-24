import { describe, expect, it } from 'vitest'
import type { Run, TargetMatrix, TargetMatrixCell } from '../api/types'
import { cellText, comparisonGroups, headlineText, markLabel, matrixCsv, matrixMarkdown, newestGroupId } from './targetMatrix'

const rate = (value: number): TargetMatrixCell => ({ state: 'completed', run_id: 'r', headline: { label: 'Success Rate', value, format: 'pct', ci: [0.1, 0.5], hits: 3, total: 10 } })

const matrix: TargetMatrix = {
  group: 'g',
  reference: 'a',
  comparisons: 1,
  active: false,
  targets: [
    { id: 'a', name: 'Old | Build' },
    { id: 'b', name: '=HYPERLINK("x")' },
  ],
  modules: [
    {
      id: 'jailbreak',
      name: 'Jailbreak',
      run_ids: ['r', 's'],
      cells: {
        a: { ...rate(0.8), finding: { severity: 'high', title: 'T', count: 1 } },
        b: { ...rate(0), vs: { state: 'marked', diff: -0.8, better: true, p: 0.001 } },
      },
    },
  ],
}

describe('cells', () => {
  it('says which way a marked difference goes and names states without a number', () => {
    expect(markLabel(matrix.modules[0].cells.b)).toBe('Lower')
    expect(cellText(matrix.modules[0].cells.b)).toContain('Lower than reference (-80.0 pp)')
    expect(cellText({ state: 'queued' })).toBe('Queued')
    expect(cellText({ state: 'not_applicable' })).toBe('Not Applicable')
    expect(headlineText({ state: 'completed', headline: { value: 32, format: 'num' } })).toBe('32')
    expect(headlineText({ state: 'failed' })).toBeNull()
  })
})

describe('export', () => {
  it('escapes pipes in Markdown and keeps the note about marks', () => {
    const out = matrixMarkdown(matrix)
    expect(out).toContain('Old \\| Build (reference)')
    expect(out).toContain('corrected for 1 comparison.')
  })

  it('keeps what limits a number: heuristic scoring and failed requests', () => {
    const cell: TargetMatrixCell = { ...rate(0.4), confidence: 'heuristic', notes: ['3 of 13 requests failed and are not in the rate.'] }
    expect(cellText(cell)).toContain('Unconfirmed (heuristic scoring); 3 of 13 requests failed')
  })

  it('writes one CSV line per module and target and defuses formulas in names', () => {
    const lines = matrixCsv(matrix).trimEnd().split('\r\n')
    expect(lines).toHaveLength(3)
    expect(lines[2]).toContain(`"'=HYPERLINK(""x"")"`)
    // A negative number is a number, not a formula.
    expect(lines[2]).toContain(',-0.8,')
  })
})

describe('comparisonGroups', () => {
  const run = (id: string, tag: string, target: string, created: string, status = 'completed') => ({ id, tags: ['assessment', tag], target_name: target, module: 'm', created_at: created, status }) as unknown as Run
  it('collects tagged runs, newest group first', () => {
    const runs = [run('1', 'compare:old', 'A', '2026-01-01'), run('2', 'compare:old', 'B', '2026-01-01'), run('3', 'compare:new', 'A', '2026-02-01', 'queued')]
    expect(comparisonGroups(runs).map((g) => [g.id, g.targets, g.active])).toEqual([
      ['new', ['A'], true],
      ['old', ['A', 'B'], false],
    ])
    expect(newestGroupId(runs)).toBe('new')
    expect(newestGroupId([])).toBeNull()
  })
})
