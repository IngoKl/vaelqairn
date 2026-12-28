import { describe, expect, it } from 'vitest'
import { draftPromptKey, isBlankNewSet, keepClientKeys, matchingPromptKeys, newDraftPrompt, promptPage, PROMPTS_PER_PAGE, toPromptIn, UNTITLED_SET } from './promptDraft'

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

  it('keeps the key of a row that a save gave an id', () => {
    const typed = newDraftPrompt(['new'])
    const sent = [{ id: 'p1', turns: ['old'], label: '', tags: [], meta: {} }, typed]
    const stored = [sent[0], { id: 'p2', turns: ['new'], label: '', tags: [], meta: {} }]
    const shown = keepClientKeys(stored, sent)
    // The row being typed into is not remounted (focus and caret stay), and it has its id for the next save.
    expect(draftPromptKey(shown[1], 1)).toBe(draftPromptKey(typed, 1))
    expect(shown[1].id).toBe('p2')
    expect(draftPromptKey(shown[0], 0)).toBe('p1')
    // Not the rows that were sent: nothing is guessed.
    expect(keepClientKeys(stored, [typed])).toBe(stored)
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

describe('promptPage', () => {
  const prompts = Array.from({ length: 250 }, (_, i) => ({ ...newDraftPrompt([`prompt ${i}`]), id: `p${i}`, label: i === 7 ? 'Needle' : '' }))

  it('shows one page of positions and clamps the page', () => {
    expect(promptPage(prompts, null, 1)).toMatchObject({ page: 1, pages: 3, total: 250 })
    expect(promptPage(prompts, null, 1).indices[0]).toBe(PROMPTS_PER_PAGE)
    expect(promptPage(prompts, null, 9).indices).toHaveLength(50)
    expect(promptPage([], null, 3)).toEqual({ indices: [], page: 0, pages: 1, total: 0 })
  })

  it('keeps the positions of the matches in the whole set', () => {
    expect(matchingPromptKeys(prompts, '  ')).toBeNull()
    expect(promptPage(prompts, matchingPromptKeys(prompts, 'needle'), 0).indices).toEqual([7])
    expect(promptPage(prompts, matchingPromptKeys(prompts, 'PROMPT 24'), 0).indices).toEqual([24, 240, 241, 242, 243, 244, 245, 246, 247, 248, 249])
  })
})
