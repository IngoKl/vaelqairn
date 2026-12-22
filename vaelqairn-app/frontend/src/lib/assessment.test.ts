import { describe, expect, it } from 'vitest'
import { assessmentEstimateNote } from './assessment'

describe('assessmentEstimateNote', () => {
  it('has nothing to say about a module that can run', () => {
    expect(assessmentEstimateNote({ requests: 10, warnings: ['Estimated 3000 requests exceeds the safety cap'] })).toBeNull()
  })

  it('turns a missing attacker into an actionable note', () => {
    expect(assessmentEstimateNote({ error: 'Invalid parameters: Attacker Target: Field required' }, { needsAttacker: true })).toBe('Needs an attacker target: pick one under Attacker LLM.')
  })

  it('names other required fields without the validation jargon', () => {
    expect(assessmentEstimateNote({ error: 'Invalid parameters: Objective: Field required' })).toBe('Needs a value the assessment does not set (Objective): start it from New Run.')
  })

  it('passes other errors through', () => {
    expect(assessmentEstimateNote({ error: 'This target has no MCP servers' })).toBe('This target has no MCP servers')
  })
})
