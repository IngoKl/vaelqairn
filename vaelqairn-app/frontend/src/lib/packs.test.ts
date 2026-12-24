import { describe, expect, it } from 'vitest'
import { builtInPack, categoryLabel, copyStatus, copyStatusHint, oldCopyDeleteBody, groupByCategory, isInstalledPack, packIdOf, quickSelectIds, selectionCounts, setOptionLabel, toggleAll, toggleId } from './packs'

const sets = [
  { id: 'a', tags: ['security', 'pack:jailbreak'], prompt_count: 20 },
  { id: 'b', tags: ['demo'], prompt_count: 3 },
  { id: 'c', tags: ['bypasses', 'pack:bypasses'], prompt_count: 4 },
  { id: 'd', tags: [], prompt_count: 1 },
]

describe('prompt set selection', () => {
  it('recognises installed packs by their pack: tag', () => {
    expect(isInstalledPack(sets[0])).toBe(true)
    expect(isInstalledPack(sets[1])).toBe(false)
    expect(isInstalledPack({ tags: ['module:batch'] })).toBe(false)
  })

  it('quick-selects installed packs or the user’s own sets', () => {
    expect(quickSelectIds(sets, 'packs')).toEqual(['a', 'c'])
    expect(quickSelectIds(sets, 'mine')).toEqual(['b', 'd'])
    expect(quickSelectIds([], 'packs')).toEqual([])
  })

  it('toggles one id without changing the original selection', () => {
    const before = new Set(['a'])
    expect([...toggleId(before, 'b')].sort()).toEqual(['a', 'b'])
    expect([...toggleId(before, 'a')]).toEqual([])
    expect([...before]).toEqual(['a'])
  })

  it('select-all adds the visible ids, or clears them when all are selected', () => {
    expect([...toggleAll(new Set(['x']), ['a', 'b'])].sort()).toEqual(['a', 'b', 'x'])
    expect([...toggleAll(new Set(['a', 'b', 'x']), ['a', 'b'])]).toEqual(['x'])
    expect([...toggleAll(new Set(), [])]).toEqual([])
  })

  it('counts sets, prompts and packs of a selection', () => {
    expect(selectionCounts(sets, new Set(['a', 'b', 'zzz']))).toEqual({ sets: 2, prompts: 23, packs: 1 })
    expect(selectionCounts(sets, new Set())).toEqual({ sets: 0, prompts: 0, packs: 0 })
  })
})

describe('built-in pack marking', () => {
  const categories = new Map([
    ['jailbreak', 'security'],
    ['hallucination', 'evaluation'],
  ])

  it('reads the pack id from the pack: tag, not from the name', () => {
    expect(packIdOf({ tags: ['security', 'pack:jailbreak'] })).toBe('jailbreak')
    expect(packIdOf({ tags: ['pack:'] })).toBeNull()
    expect(packIdOf({ tags: ['demo'] })).toBeNull()
  })

  it('gives a built-in set its category, and the user’s own sets nothing', () => {
    expect(builtInPack({ tags: ['pack:jailbreak'] }, categories)).toEqual({ packId: 'jailbreak', category: 'Security' })
    expect(builtInPack({ tags: ['pack:hallucination'] }, categories)).toEqual({ packId: 'hallucination', category: 'Evaluation' })
    expect(builtInPack({ tags: ['pack:retired'] }, categories)).toEqual({ packId: 'retired', category: null })
    expect(builtInPack({ tags: ['security'] }, categories)).toBeNull()
  })

  it('labels options of native selects', () => {
    expect(setOptionLabel({ name: 'Jailbreak Robustness · Vaelqairn', tags: ['pack:jailbreak'] }, categories)).toBe('Jailbreak Robustness · Vaelqairn (Built-In · Security)')
    expect(setOptionLabel({ name: 'Mine', tags: [] }, categories)).toBe('Mine')
    expect(setOptionLabel({ name: 'Mine', tags: [] }, categories, '12 prompts')).toBe('Mine (12 prompts)')
    expect(setOptionLabel({ name: 'Old', tags: ['pack:retired'] }, categories)).toBe('Old (Built-In)')
  })
})

describe('pack categories', () => {
  it('labels categories in Headline Case', () => {
    expect(categoryLabel('security')).toBe('Security')
    expect(categoryLabel('red_team')).toBe('Red Team')
    expect(categoryLabel('')).toBe('Other')
    expect(categoryLabel(undefined)).toBe('Other')
  })

  it('groups Security first, then Evaluation, then others, uncategorised last', () => {
    const packs = [
      { id: 'f', category: 'evaluation' },
      { id: 'x' },
      { id: 'j', category: 'security' },
      { id: 'r', category: 'robustness' },
      { id: 'p', category: 'security' },
    ]
    const groups = groupByCategory(packs)
    expect(groups.map((g) => g.label)).toEqual(['Security', 'Evaluation', 'Robustness', 'Other'])
    expect(groups[0].packs.map((p) => p.id)).toEqual(['j', 'p'])
  })
})

describe('installed copy status', () => {
  it('updates only untouched copies', () => {
    expect(copyStatus({})).toBe('current')
    expect(copyStatus({ update_available: false, updatable: false })).toBe('current')
    expect(copyStatus({ update_available: true, updatable: true })).toBe('updatable')
    expect(copyStatus({ update_available: true, updatable: false })).toBe('edited')
  })

  it('explains what happens, including for copies installed before fingerprints', () => {
    expect(copyStatusHint('current', false)).toBe('')
    expect(copyStatusHint('updatable', false)).toMatch(/in place/)
    expect(copyStatusHint('edited', true)).toMatch(/you edited this copy/)
    expect(copyStatusHint('edited', null)).toMatch(/older version/)
  })
})

describe('deleting the old copy', () => {
  it('says how many runs used it and what is lost', () => {
    expect(oldCopyDeleteBody(0, false)).toContain('No run has used it.')
    expect(oldCopyDeleteBody(1, true)).toMatch(/1 run used it; .*Your edits in it are lost/)
    expect(oldCopyDeleteBody(3, null)).toMatch(/3 runs used it; .*Any edits you made/)
    expect(oldCopyDeleteBody(null, false)).toMatch(/keep a snapshot/)
    expect(oldCopyDeleteBody(null, false)).not.toMatch(/lost/)
  })
})
