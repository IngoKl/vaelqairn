import { describe, expect, it } from 'vitest'
import { cellTag } from './Compare'

describe('cellTag', () => {
  const cells = (...repetitions: number[]) => repetitions.map((repetition) => ({ repetition }))

  it('names the repetition, or the place in the row when a repetition sent the same test several times', () => {
    expect(cellTag(cells(0), 0)).toBeNull()
    expect(cellTag(cells(0, 1, 2), 2)).toBe('rep 3')
    expect(cellTag(cells(0, 0, 0), 2)).toBe('try 3')
  })
})
