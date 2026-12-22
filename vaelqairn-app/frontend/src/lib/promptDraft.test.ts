import { describe, expect, it } from 'vitest'
import { draftPromptKey, isBlankNewSet, newDraftPrompt, toPromptIn, UNTITLED_SET } from './promptDraft'

describe('prompt drafts', () => {
  it('gives every new prompt its own key, kept when rows above it go', () => {
    const rows = [newDraftPrompt(['a']), newDraftPrompt(['b']), newDraftPrompt(['c'])]
    const keys = rows.map(draftPromptKey)
    expect(new Set(keys).size).toBe(3)
    // Deleting the first row: the others keep their keys (index keys would shift).
    expect(rows.slice(1).map(draftPromptKey)).toEqual(keys.slice(1))
    // Editing a row (spread) keeps its key.
    expect(draftPromptKey({ ...rows[1], turns: ['b2'] }, 0)).toBe(keys[1])
  })

  it('keys saved prompts by their server id', () => {
    expect(draftPromptKey({ id: 'p1', turns: ['x'], label: '', tags: [], meta: {} }, 4)).toBe('p1')
    expect(draftPromptKey({ turns: ['x'], label: '', tags: [], meta: {} }, 4)).toBe('row-4')
  })

  it('sends prompts without the client key', () => {
    const p = newDraftPrompt(['hi', 'there'])
    expect(toPromptIn(p)).toEqual({ turns: ['hi', 'there'], label: '', tags: [], meta: {} })
    expect('clientKey' in toPromptIn(p)).toBe(false)
  })
})

describe('isBlankNewSet', () => {
  const blank = { name: UNTITLED_SET, description: '', tags: [], variables: [], prompts: [] }
  it('recognises the set New Set created and nobody touched', () => {
    expect(isBlankNewSet(blank)).toBe(true)
    expect(isBlankNewSet({ ...blank, prompts: undefined, prompt_count: 0 })).toBe(true)
  })
  it('keeps a set with anything of the user in it', () => {
    expect(isBlankNewSet({ ...blank, name: 'Refund Questions' })).toBe(false)
    expect(isBlankNewSet({ ...blank, prompts: [{}] })).toBe(false)
    expect(isBlankNewSet({ ...blank, prompts: undefined, prompt_count: 2 })).toBe(false)
    expect(isBlankNewSet({ ...blank, description: 'later' })).toBe(false)
    expect(isBlankNewSet({ ...blank, tags: ['module:batch'] })).toBe(false)
  })
})
