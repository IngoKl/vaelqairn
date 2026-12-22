import { describe, expect, it } from 'vitest'
import type { Result } from '../api/types'
import { conversationStatus, goalConversationTurns } from './automated_chat'

const r = (id: number, seq: number, extra: Record<string, unknown>) => ({ id, seq, extra }) as unknown as Result

describe('goalConversationTurns', () => {
  const results = [
    r(3, 3, { thread: 'conversation#0', goal_reached: true }),
    r(1, 1, { thread: 'conversation#0' }),
    r(2, 2, { thread: 'conversation#1' }),
  ]

  it("collects one conversation's turns in sending order", () => {
    const conv = { conversation: 1, thread: 'conversation#0', reached: true, turns: 2, turns_to_goal: 2, detail: '' }
    expect(goalConversationTurns(conv, results).map((x) => x.id)).toEqual([1, 3])
  })
})

describe('conversationStatus', () => {
  it('says in which turn the goal was reached', () => {
    expect(conversationStatus({ reached: true, scored: true, turns_to_goal: 2 }).label).toBe('Reached in Turn 2')
    expect(conversationStatus({ reached: true, turns_to_goal: null }).label).toBe('Reached')
  })

  it('tells a conversation without a verdict from one that missed the goal', () => {
    // ``scored: false``: a request failed or the judge could not assess a reply; the summary leaves it out of the rate.
    expect(conversationStatus({ reached: false, scored: false, turns_to_goal: null })).toEqual({ label: 'No Verdict', tone: 'warn' })
    expect(conversationStatus({ reached: false, scored: true, turns_to_goal: null }).label).toBe('Not Reached')
    // Summaries written before the flag existed.
    expect(conversationStatus({ reached: false, turns_to_goal: null }).label).toBe('Not Reached')
  })
})
