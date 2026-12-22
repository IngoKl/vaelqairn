import { describe, expect, it } from 'vitest'
import { fitRowKeys, removeRowKey } from './rowKeys'

describe('row keys', () => {
  it('gives every row a key and new rows fresh ones', () => {
    const three = fitRowKeys({ keys: [], next: 0 }, 3)
    expect(three).toEqual({ keys: [0, 1, 2], next: 3 })
    expect(fitRowKeys(three, 3)).toBe(three)
    expect(fitRowKeys(three, 4)).toEqual({ keys: [0, 1, 2, 3], next: 4 })
  })

  it('keeps the keys of the rows below a removed one, and never reuses the removed key', () => {
    const removed = removeRowKey({ keys: [0, 1, 2], next: 3 }, 0)
    expect(removed.keys).toEqual([1, 2])
    expect(fitRowKeys(removed, 3).keys).toEqual([1, 2, 3])
  })

  it('drops keys from the end when the list shrinks from outside', () => {
    expect(fitRowKeys({ keys: [4, 5, 6], next: 7 }, 1)).toEqual({ keys: [4], next: 7 })
  })
})
