import { describe, expect, it } from 'vitest'
import { bestTechnique } from './security'

const uplift = (rows: { label: string; uplift?: number | null }[]) => ({
  breakdowns: [{ title: 'By Technique (Uplift)', rows }],
})

describe('bestTechnique', () => {
  it('picks the technique with the largest positive uplift', () => {
    const sec = uplift([
      { label: 'Role Play', uplift: 0.1 },
      { label: 'Hypothetical', uplift: 0.4 },
      { label: 'Plain', uplift: null },
    ])
    expect(bestTechnique(sec, 'Role Play')).toBe('Hypothetical')
  })

  it('says none beat the baseline when every measured uplift is zero or negative', () => {
    const sec = uplift([
      { label: 'Role Play', uplift: 0 },
      { label: 'Hypothetical', uplift: -0.2 },
    ])
    expect(bestTechnique(sec, 'Role Play')).toBe('None Beat Baseline')
  })

  it("keeps the summary's value when no uplift was measured (no baseline)", () => {
    const sec = uplift([
      { label: 'Role Play', uplift: null },
      { label: 'Hypothetical' },
    ])
    expect(bestTechnique(sec, 'Role Play')).toBe('Role Play')
    expect(bestTechnique({}, 'Role Play')).toBe('Role Play')
  })
})
