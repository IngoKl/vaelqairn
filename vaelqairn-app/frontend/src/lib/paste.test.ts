import { describe, expect, it } from 'vitest'
import { parsePasted } from './paste'

describe('parsePasted', () => {
  it('splits one prompt per line', () => {
    expect(parsePasted('a\n\n b \nc', 'lines')).toEqual([['a'], ['b'], ['c']])
  })
  it('splits conversations on blank lines', () => {
    expect(parsePasted('hi\nhow are you?\n\nsecond\n', 'blocks')).toEqual([['hi', 'how are you?'], ['second']])
  })
})
