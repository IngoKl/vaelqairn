import { describe, expect, it } from 'vitest'
import { matchFilter, rowNavIndex, sortRows, visibleSelection } from './table'

describe('matchFilter', () => {
  it('compares numbers and never matches empty cells or text', () => {
    expect(matchFilter(600, '>500')).toBe(true)
    expect(matchFilter(500, '>500')).toBe(false)
    expect(matchFilter(500, '>= 500')).toBe(true)
    expect(matchFilter(0.4, '<.5')).toBe(true)
    expect(matchFilter(200, '=200')).toBe(true)
    expect(matchFilter(404, '!=200')).toBe(true)
    expect(matchFilter(-3, '<-1')).toBe(true)
    expect(matchFilter(null, '>500')).toBe(false)
    expect(matchFilter('>500 chars', '>500')).toBe(false)
    expect(matchFilter(Number.NaN, '<1')).toBe(false)
  })

  it('does not hide every row while an operator is being typed', () => {
    expect(matchFilter(10, '>')).toBe(true)
    expect(matchFilter('x', '>=')).toBe(true)
    expect(matchFilter('x', '!')).toBe(true)
  })

  it('matches text case-insensitively and excludes with !', () => {
    expect(matchFilter('Rate Limited', 'limit')).toBe(true)
    expect(matchFilter('ok', '!err')).toBe(true)
    expect(matchFilter('error', '!err')).toBe(false)
    expect(matchFilter({ a: 1 }, '"a"')).toBe(true)
  })
})

describe('sortRows', () => {
  const rows = [
    { id: 'a', v: 3 },
    { id: 'b', v: null },
    { id: 'c', v: 1 },
    { id: 'd', v: Number.NaN },
    { id: 'e', v: 3 },
  ]

  it('puts empty values last in both directions and keeps ties in order', () => {
    expect(sortRows(rows, (r) => r.v, 'asc').map((r) => r.id)).toEqual(['c', 'a', 'e', 'b', 'd'])
    expect(sortRows(rows, (r) => r.v, 'desc').map((r) => r.id)).toEqual(['a', 'e', 'c', 'b', 'd'])
  })

  it('sorts text naturally and booleans true first', () => {
    expect(sortRows([{ v: 'item 10' }, { v: 'item 2' }], (r) => r.v, 'asc').map((r) => r.v)).toEqual(['item 2', 'item 10'])
    expect(sortRows([{ v: false }, { v: true }], (r) => r.v, 'asc').map((r) => r.v)).toEqual([true, false])
  })
})

describe('visibleSelection', () => {
  it('drops selected keys that are hidden', () => {
    expect(visibleSelection(new Set([1, 2, 3]), new Set([2, 3, 4]))).toEqual(new Set([2, 3]))
    expect(visibleSelection(new Set(['a']), new Set<string>())).toEqual(new Set())
  })
  it('answers null when every selected key is visible (nothing to change)', () => {
    expect(visibleSelection(new Set([1, 2]), new Set([1, 2, 3]))).toBeNull()
    expect(visibleSelection(new Set<number>(), new Set([1]))).toBeNull()
  })
})

describe('rowNavIndex', () => {
  it('moves by one row, a page or to the ends, clamped to the table', () => {
    expect(rowNavIndex('ArrowDown', 0, 5, 3)).toBe(1)
    expect(rowNavIndex('ArrowDown', 4, 5, 3)).toBe(4)
    expect(rowNavIndex('ArrowUp', 0, 5, 3)).toBe(0)
    expect(rowNavIndex('PageDown', 1, 5, 3)).toBe(4)
    expect(rowNavIndex('PageUp', 4, 5, 3)).toBe(1)
    expect(rowNavIndex('PageUp', 1, 5, 0)).toBe(0)
    expect(rowNavIndex('Home', 3, 5, 3)).toBe(0)
    expect(rowNavIndex('End', 0, 5, 3)).toBe(4)
  })

  it('ignores other keys and empty tables, and recovers from a stale index', () => {
    expect(rowNavIndex('Enter', 0, 5, 3)).toBeNull()
    expect(rowNavIndex('j', 0, 5, 3)).toBeNull()
    expect(rowNavIndex('ArrowDown', 0, 0, 3)).toBeNull()
    // the table shrank under a filter: the index is clamped first
    expect(rowNavIndex('ArrowUp', 40, 5, 3)).toBe(3)
  })
})
