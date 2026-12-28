import { describe, expect, it } from 'vitest'
import type { SuggestionGroup, SuggestionMember } from '../api/types'
import { groupOf, groupRuns, groupRunsByModule, neighbourOf, suggestionSignature } from './suggestions'

const member = (run_id: string, key: string): SuggestionMember => ({ run_id, run_name: `Run ${run_id}`, module: 'jailbreak', module_name: 'Jailbreak', key, title: key, severity: 'high', category: '', description: '' })
const group = (id: string, members: SuggestionMember[]) => ({ id, members }) as SuggestionGroup

describe('suggestion groups', () => {
  const groups = [group('g1', [member('a', 'x'), member('b', 'x'), member('a', 'y')]), group('g2', [member('a', 'z')])]

  it('finds the group of one run’s suggestion', () => {
    expect(groupOf(groups, 'b', 'x')?.id).toBe('g1')
    expect(groupOf(groups, 'b', 'z')).toBeUndefined()
  })

  it('lists each run of a group once', () => {
    expect(groupRuns(groups[0]).map((r) => r.id)).toEqual(['a', 'b'])
  })

  it('names a module once, however many of its runs found the problem', () => {
    const other = { ...member('c', 'x'), module: 'many_shot' }
    expect(groupRunsByModule(group('g', [member('a', 'x'), other, member('b', 'x')])).map((runs) => runs.map((r) => r.id))).toEqual([['a', 'b'], ['c']])
  })

  it('goes on with the next group once one is decided', () => {
    expect(neighbourOf(groups, 'g1')).toBe('g2')
    expect(neighbourOf(groups, 'g2')).toBe('g1')
    expect(neighbourOf([groups[0]], 'g1')).toBeNull()
    expect(neighbourOf(groups, 'gone')).toBeNull()
  })

  it('changes its signature when a suggestion is dismissed', () => {
    const run = { id: 'a', summary: { findings: [{ key: 'x' }] }, dismissed_suggestions: [] }
    expect(suggestionSignature([{ ...run, dismissed_suggestions: ['x'] }])).not.toBe(suggestionSignature([run]))
    expect(suggestionSignature([{ id: 'b', summary: {}, dismissed_suggestions: [] }])).toBe('[]')
  })
})
