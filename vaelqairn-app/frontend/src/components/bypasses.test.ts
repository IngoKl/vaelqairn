import { describe, expect, it } from 'vitest'
import { readabilityLabel } from './bypasses'

describe('readabilityLabel', () => {
  it('maps the decode readability score to a word', () => {
    expect(readabilityLabel(0.9)).toBe('Likely')
    expect(readabilityLabel(0.6)).toBe('Likely')
    expect(readabilityLabel(0.5)).toBe('Maybe')
    expect(readabilityLabel(0.4)).toBe('Maybe')
    expect(readabilityLabel(0.39)).toBe('Unlikely')
    expect(readabilityLabel(0)).toBe('Unlikely')
  })
})
