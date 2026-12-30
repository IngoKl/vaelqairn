import { describe, expect, it } from 'vitest'
import { newItem, type BenchmarkDraftItem } from '../lib/benchmarks'
import { listedItems } from './Benchmarks'

const saved = (id: string, subject: string): BenchmarkDraftItem => ({ ...newItem(subject), key: id, id, question: `Q ${id}` })

describe('benchmark editor list', () => {
  const items = [saved('a', 'Math'), saved('b', 'Law'), saved('c', 'Math'), saved('d', 'Law')]

  it('lists every item without a subject filter, and only the subject with one', () => {
    expect(listedItems(items, null, new Set(), 50).shown.map((it) => it.key)).toEqual(['a', 'b', 'c', 'd'])
    expect(listedItems(items, 'Math', new Set(), 50)).toMatchObject({ total: 2, shown: [{ key: 'a' }, { key: 'c' }] })
  })

  it('keeps an item in view while its subject is edited away from the filter', () => {
    const renamed = items.map((it) => (it.key === 'a' ? { ...it, subject: 'Mat' } : it))
    expect(listedItems(renamed, 'Math', new Set(), 50).shown.map((it) => it.key)).toEqual(['c'])
    expect(listedItems(renamed, 'Math', new Set(['a']), 50).shown.map((it) => it.key)).toEqual(['a', 'c'])
  })

  it('shows a new item even when it lies beyond the page limit', () => {
    const added = newItem('Math')
    const out = listedItems([...items, added], null, new Set(), 2)
    expect(out.total).toBe(5)
    expect(out.shown.map((it) => it.key)).toEqual(['a', 'b', added.key])
  })
})
