import { describe, expect, it } from 'vitest'
import type { Prompt } from '../api/types'
import { itemProblem, newItem, toItem, toPromptIn } from './benchmarks'
import { eligibleModuleIds, setMatches } from './setModules'

const prompt = (meta: Record<string, unknown>, turns = ['Q?']): Prompt => ({ id: 'p1', position: 0, turns, label: 'L', tags: ['t'], meta })

describe('benchmark items', () => {
  it('round-trips a multiple-choice item and keeps other meta keys', () => {
    const item = toItem(prompt({ choices: ['a', 'b', 'c'], answer: 1, subject: 'Math', source: 'x' }))
    expect(item.answer).toBe('B')
    expect(itemProblem(item)).toBeNull()
    expect(toPromptIn(item)).toEqual({ id: 'p1', turns: ['Q?'], label: 'L', tags: ['t'], meta: { source: 'x', subject: 'Math', choices: ['a', 'b', 'c'], answer: 'B' } })
  })

  it('reads the answer key the way the scoring does: a letter, a 0-based index or the option text', () => {
    const answer = (a: unknown, choices = ['Paris', 'Rome', 'St. Gallen']) => toItem(prompt({ choices, answer: a })).answer
    expect(answer('b')).toBe('B')
    expect(answer(2)).toBe('C')
    expect(answer('2')).toBe('C') // an index kept as text (a hand-edited or CSV-made key)
    expect(answer(' rome ')).toBe('B')
    expect(answer('st gallen')).toBe('C') // compared without case, spacing and punctuation
    // nothing it names: the editor asks for the correct option instead of guessing one
    expect(answer(3)).toBe('')
    expect(answer(1.5)).toBe('')
    expect(answer('7')).toBe('')
    expect(answer('Berlin')).toBe('')
    expect(answer(null)).toBe('')
    // more options than letters: the scoring reads no letter either
    expect(answer(0, Array.from({ length: 27 }, (_, i) => `o${i}`))).toBe('')
    expect(itemProblem(toItem(prompt({ choices: ['a', 'b'], answer: 5 })))).toBe('Pick the correct option')
  })

  it('reads a short-answer item and its accepted answers', () => {
    const item = toItem(prompt({ answer: ['H2O', 'H₂O'] }))
    expect(item.choices).toEqual([])
    expect(toPromptIn(item).meta).toEqual({ answer: ['H2O', 'H₂O'] })
    expect(toPromptIn({ ...item, answers: ['Mars', ''] }).meta).toEqual({ answer: 'Mars' })
  })

  it('names what keeps an item from being scored', () => {
    expect(itemProblem(newItem())).toBe('Items without a question are not saved')
    expect(itemProblem({ ...newItem(), question: 'Q', choices: ['a', ''] })).toBe('A multiple-choice item needs two or more options')
    expect(itemProblem({ ...newItem(), question: 'Q', choices: ['a', 'b'], answer: 'C' })).toBe('Pick the correct option')
    expect(itemProblem({ ...newItem(), question: 'Q', choices: [], answers: [] })).toBe('No accepted answer')
  })
})

describe('benchmark eligibility', () => {
  const modules = [
    { id: 'batch', prompt_set: 'optional' as const },
    { id: 'capability_benchmark', prompt_set: 'optional' as const, pack: 'capability_benchmark', benchmark: true },
  ]
  it('keeps benchmark sets and benchmark modules together', () => {
    expect(eligibleModuleIds({ tags: ['benchmark'] }, modules)).toEqual(['capability_benchmark'])
    expect(eligibleModuleIds({ tags: [] }, modules)).toEqual(['batch'])
    expect(setMatches({ tags: ['benchmark'] }, 'batch', modules)).toBe(false)
    expect(setMatches({ tags: [] }, 'capability_benchmark', modules)).toBe(false)
    expect(setMatches({ tags: ['benchmark', 'pack:capability_benchmark'] }, 'capability_benchmark', modules)).toBe(true)
  })
})
