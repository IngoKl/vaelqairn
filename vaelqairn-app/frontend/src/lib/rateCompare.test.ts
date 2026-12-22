import { describe, expect, it } from 'vitest'
import { changeVerdict, comparableFirst, fmtPp, fmtPpCi } from './rateCompare'

describe('rate comparison formatting', () => {
  it('formats signed percentage points', () => {
    expect(fmtPp(-0.42)).toBe('-42.0 pp')
    expect(fmtPp(0.05)).toBe('+5.0 pp')
    expect(fmtPp(0)).toBe('0.0 pp')
    expect(fmtPp(-0.00001)).toBe('0.0 pp')
    expect(fmtPp(0.0004)).toBe('0.0 pp') // rounds to zero: no sign, like its negative twin
    expect(fmtPp(0.0006)).toBe('+0.1 pp')
    expect(fmtPp(null)).toBe('—')
  })

  it('formats difference intervals', () => {
    expect(fmtPpCi([-0.6, -0.2])).toBe('-60 to -20 pp')
    expect(fmtPpCi([-0.1, 0.3])).toBe('-10 to +30 pp')
    expect(fmtPpCi([-0.001, 0.2])).toBe('0 to +20 pp') // rounds to zero: no "-0"
    expect(fmtPpCi([0, 0.004])).toBe('0 to 0 pp')
    expect(fmtPpCi(null)).toBe('')
  })

  it('only calls a change when the interval excludes zero', () => {
    expect(changeVerdict([-0.6, -0.2])).toBe('lower')
    expect(changeVerdict([0.1, 0.4])).toBe('higher')
    expect(changeVerdict([-0.1, 0.3])).toBe('unclear')
    expect(changeVerdict(null)).toBe('unknown')
  })
})

describe('comparableFirst', () => {
  const run = (id: string, module: string, set: string | null = null) => ({ id, module, prompt_set_id: set })
  it('lists the picked run, then runs it can be lined up with, then the rest', () => {
    const runs = [run('a', 'batch'), run('b', 'jailbreak', 's1'), run('c', 'jailbreak'), run('d', 'jailbreak', 's1'), run('e', 'batch')]
    expect(comparableFirst(runs, ['d']).map((r) => r.id)).toEqual(['d', 'b', 'c', 'a', 'e'])
  })
  it('keeps the order when nothing is picked', () => {
    const runs = [run('a', 'batch'), run('b', 'jailbreak')]
    expect(comparableFirst(runs, []).map((r) => r.id)).toEqual(['a', 'b'])
  })
})
