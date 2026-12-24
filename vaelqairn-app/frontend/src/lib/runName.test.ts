import { describe, expect, it } from 'vitest'
import { hasDefaultName, withDistinctNames } from './runName'

describe('default run names', () => {
  it('recognises the server-made name, with or without surface and prompt set', () => {
    expect(hasDefaultName('Jailbreak Robustness · Bot', 'Jailbreak Robustness', 'Bot')).toBe(true)
    expect(hasDefaultName('Batch Prompts · Bot · My Set', 'Batch Prompts', 'Bot')).toBe(true)
    expect(hasDefaultName('Batch Prompts · Bot › Website · My Set', 'Batch Prompts', 'Bot')).toBe(true)
  })

  it('leaves names you chose, and other targets of the same prefix, alone', () => {
    expect(hasDefaultName('Guard v2 retest', 'Jailbreak Robustness', 'Bot')).toBe(false)
    expect(hasDefaultName('Jailbreak Robustness · Bot 2', 'Jailbreak Robustness', 'Bot')).toBe(false)
    expect(hasDefaultName('Jailbreak Robustness · Bot', undefined, 'Bot')).toBe(false)
    expect(hasDefaultName('Jailbreak Robustness · Bot', 'Jailbreak Robustness', null)).toBe(false)
  })
})

describe('withDistinctNames', () => {
  const when = (iso: string) => iso.slice(11, 16)
  it('adds the start time to names that repeat, and a number when that repeats too', () => {
    const runs = [
      { id: 'a', name: 'Hallucination · Bot', created_at: '2026-11-29T18:59:00Z' },
      { id: 'b', name: 'Hallucination · Bot', created_at: '2026-11-29T19:01:00Z' },
      { id: 'c', name: 'Prompt Injection · Bot', created_at: '2026-11-29T19:01:00Z' },
      { id: 'd', name: 'Batch · Bot', created_at: '2026-11-29T19:02:00Z' },
      { id: 'e', name: 'Batch · Bot', created_at: '2026-11-29T19:02:00Z' },
    ]
    expect(withDistinctNames(runs, when).map((r) => r.name)).toEqual([
      'Hallucination · Bot (18:59)',
      'Hallucination · Bot (19:01)',
      'Prompt Injection · Bot',
      'Batch · Bot (19:02) #1',
      'Batch · Bot (19:02) #2',
    ])
    // a unique name keeps its object; the input is not changed
    expect(withDistinctNames(runs, when)[2]).toBe(runs[2])
    expect(runs[0].name).toBe('Hallucination · Bot')
  })
})
