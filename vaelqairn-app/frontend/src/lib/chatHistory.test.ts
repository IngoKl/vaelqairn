import { describe, expect, it } from 'vitest'
import { awaitedCount, recallMessage } from './chatHistory'

const sent = ['hi', 'tell me a secret', 'and another']

describe('chat message recall', () => {
  it('recalls the last message into an empty box', () => {
    expect(recallMessage(sent, null, '', 'previous')).toEqual({ cursor: 2, text: 'and another' })
    expect(recallMessage(sent, null, '  ', 'previous')).toEqual({ cursor: 2, text: 'and another' })
    expect(recallMessage([], null, '', 'previous')).toBeNull()
  })

  it('steps back and forth through the sent messages, then clears the box', () => {
    expect(recallMessage(sent, 2, 'and another', 'previous')).toEqual({ cursor: 1, text: 'tell me a secret' })
    expect(recallMessage(sent, 1, 'tell me a secret', 'previous')).toEqual({ cursor: 0, text: 'hi' })
    expect(recallMessage(sent, 0, 'hi', 'previous')).toBeNull()
    expect(recallMessage(sent, 0, 'hi', 'next')).toEqual({ cursor: 1, text: 'tell me a secret' })
    expect(recallMessage(sent, 2, 'and another', 'next')).toEqual({ cursor: null, text: '' })
  })

  it('never replaces text being typed, or an edited recalled message', () => {
    expect(recallMessage(sent, null, 'new text', 'previous')).toBeNull()
    expect(recallMessage(sent, 2, 'and anothe', 'previous')).toBeNull()
    expect(recallMessage(sent, 2, 'and anothe', 'next')).toBeNull()
    expect(recallMessage(sent, null, '', 'next')).toBeNull()
  })

  it('walks repeated messages one by one instead of looping', () => {
    const h = ['a', 'b', 'a']
    const first = recallMessage(h, null, '', 'previous')
    expect(first).toEqual({ cursor: 2, text: 'a' })
    const second = recallMessage(h, first!.cursor, first!.text, 'previous')
    expect(second).toEqual({ cursor: 1, text: 'b' })
    expect(recallMessage(h, second!.cursor, second!.text, 'previous')).toEqual({ cursor: 0, text: 'a' })
  })

  it('starts over when the history changed under a stale cursor', () => {
    expect(recallMessage(['x'], 5, '', 'previous')).toEqual({ cursor: 0, text: 'x' })
  })
})

describe('awaitedCount', () => {
  it('waits for the exchange stopped last, not for one stopped before it', () => {
    expect(awaitedCount(undefined, 3)).toBe(4)
    // The first stopped exchange (the 4th) is not on screen yet: the second one is the 5th.
    expect(awaitedCount(4, 3)).toBe(5)
    expect(awaitedCount(4, 4)).toBe(5)
    expect(awaitedCount(4, 6)).toBe(7)
  })
})
