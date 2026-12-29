import { describe, expect, it } from 'vitest'
import { canaryAlnum, canaryProblems } from './canaries'

const row = (key: string, value: string, target_id: string | null = null) => ({ key, value, target_id })

describe('planted canary checks', () => {
  it('normalizes like the server', () => {
    expect(canaryAlnum('ZX-4821 qv')).toBe('zx4821qv')
    expect(canaryAlnum('ＰＺ７３')).toBe('pz73') // fullwidth folds to ASCII
    expect(canaryAlnum('РZ7316')).toBe('pz7316') // a Cyrillic look-alike folds to Latin, as the server's fold()
  })

  it('flags short values and ignores empty rows', () => {
    const p = canaryProblems([row('a', ''), row('b', 'a-b-c'), row('c', 'ABCD')])
    expect(p.a).toBe('')
    expect(p.b).toMatch(/Too short/)
    expect(p.c).toBe('')
  })

  it('flags the second of two equal values for the same target only', () => {
    const p = canaryProblems([row('a', 'ZX-4821'), row('b', 'zx 4821'), row('c', 'ZX4821', 't1')])
    expect(p.a).toBe('')
    expect(p.b).toMatch(/twice/)
    expect(p.c).toBe('')
  })
})
