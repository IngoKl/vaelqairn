import { describe, expect, it } from 'vitest'
import { SEVERITIES, SEVERITY_TONE, severityLabel, severityRank } from './severity'

describe('severity', () => {
  it('orders worst first and ranks unknown values last', () => {
    expect(SEVERITIES[0]).toBe('critical')
    expect(severityRank('critical')).toBe(0)
    expect(severityRank('info')).toBe(4)
    expect(severityRank('whatever')).toBe(SEVERITIES.length)
  })

  it('labels and colours every severity', () => {
    expect(severityLabel('high')).toBe('High')
    for (const s of SEVERITIES) expect(SEVERITY_TONE[s]).toBeTruthy()
  })
})
