import { describe, expect, it } from 'vitest'
import { distinctTone, perPromptTable } from './batch'

describe('Batch Prompts per-prompt table', () => {
  const row = (responses: number, ok: number, unique: number) => ({ prompt_index: 0, input: 'Q', variables: {}, responses, ok, unique_responses: unique, latency_mean_ms: 10 })

  it('shows Distinct Replies only when a prompt was sent more than once', () => {
    const repeated = perPromptTable([row(3, 3, 2), row(3, 3, 1)])
    expect(repeated.columns).toContain('distinct_replies')
    expect(repeated.columns).not.toContain('unique_responses')
    expect(repeated.rows[0].distinct_replies).toBe(2)
    expect(perPromptTable([row(1, 1, 1), row(1, 0, 0)]).columns).not.toContain('distinct_replies')
  })

  it('colours the count: the same reply every time is good, several warn, no OK reply is neutral', () => {
    expect(distinctTone(1, 3)).toBe('ok')
    expect(distinctTone(2, 3)).toBe('warn')
    expect(distinctTone(0, 0)).toBe('neutral')
    expect(distinctTone(1, 1)).toBe('neutral') // one reply: nothing to compare
  })
})
