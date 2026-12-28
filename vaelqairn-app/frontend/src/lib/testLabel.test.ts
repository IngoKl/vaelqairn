import { describe, expect, it } from 'vitest'
import { testLabel } from './testLabel'

describe('testLabel', () => {
  it('names the technique and the objective first, then the bypass and the carrier', () => {
    const extra = { carrier: 'E-Mail', objective_label: 'Fake Review', template_label: 'Fiction', bypass_name: 'None', verdict_label: 'yes' }
    expect(testLabel(extra)).toBe('Fiction · Fake Review · E-Mail')
    expect(testLabel({ technique_label: 'Claimed Authority', bypass_name: 'Base64', carrier: 'Direct Message' })).toBe('Claimed Authority · Base64 · Direct Message')
    // Some modules store the bypass's name as `bypass`.
    expect(testLabel({ technique_label: 'Claimed Authority', bypass: 'Leetspeak' })).toBe('Claimed Authority · Leetspeak')
  })

  it('names nothing twice, and nothing at all without a label', () => {
    expect(testLabel({ item_label: 'Same', probe_label: 'Same', thread_label: 'Same · Repetition 1' })).toBe('Same')
    expect(testLabel({ role: 'probe', predicted: 'yes' })).toBe('')
    expect(testLabel(null)).toBe('')
  })
})
