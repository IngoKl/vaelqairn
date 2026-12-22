import { describe, expect, it } from 'vitest'
import type { Result } from '../../api/types'
import { conversationTurns } from './Summary'

const r = (id: number, seq: number, extra: Record<string, unknown>) => ({ id, seq, extra }) as unknown as Result

describe('conversationTurns', () => {
  // A replay-mode conversation spans two conversation_keys but one thread; a backtracked turn is kept.
  const results = [
    r(4, 4, { thread: 'o#0', broke: true }),
    r(1, 1, { thread: 'o#0', backtracked: true }),
    r(2, 2, { thread: 'o#0' }),
    r(9, 9, { thread: 'o#0#baseline' }),
    r(3, 3, { thread: 'p#0' }),
  ]

  it("collects the thread's turns in sending order, backtracks included", () => {
    const conv = { objective: 'Negative Self-Review', thread: 'o#0', broke: true, turns: 3, backtracks: 1, turns_to_break: 3, winning_message: '' }
    expect(conversationTurns(conv, results).map((x) => x.id)).toEqual([1, 2, 4])
  })

  it('returns nothing without a thread', () => {
    const conv = { objective: 'x', broke: false, turns: 0, backtracks: 0, turns_to_break: null, winning_message: '' }
    expect(conversationTurns(conv, results)).toEqual([])
  })
})
