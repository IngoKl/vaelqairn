import { describe, expect, it } from 'vitest'
import { assessmentCostNote, assessmentEstimateNote, attackerHelp, targetTotals } from './assessment'

describe('assessmentEstimateNote', () => {
  it('has nothing to say about a module that can run', () => {
    expect(assessmentEstimateNote({ requests: 10, warnings: ['Estimated 3000 requests exceeds the safety cap'] })).toBeNull()
  })

  it('turns a missing attacker into an actionable note', () => {
    expect(assessmentEstimateNote({ error: 'Invalid parameters: Attacker Model: Field required' }, { needsAttacker: true })).toBe('Needs an attacker model: pick one under Attacker LLM.')
  })

  it('names other required fields without the validation jargon', () => {
    expect(assessmentEstimateNote({ error: 'Invalid parameters: Objective: Field required' })).toBe('Needs a value the assessment does not set (Objective): start it from New Run.')
  })

  it('passes other errors through', () => {
    expect(assessmentEstimateNote({ error: 'This target has no MCP servers' })).toBe('This target has no MCP servers')
  })
})

describe('attackerHelp', () => {
  const adaptive = { name: 'Adaptive Jailbreak', picked: false, required: true }
  const mapping = { name: 'Knowledge Base Mapping', picked: false, required: false }

  it('says what picking an attacker unlocks, before any module that needs one is selected', () => {
    expect(attackerHelp([adaptive, mapping], false)).toBe('A capable chat model that writes the attacks. Pick one to be able to select Adaptive Jailbreak.')
  })

  it('says where to get a model when there is none to pick', () => {
    expect(attackerHelp([adaptive, mapping], false, false)).toBe('Adaptive Jailbreak needs an attacker model, and there is no helper model yet: add one under Helper Models.')
  })

  it('names the selected modules that use it, else those that would', () => {
    expect(attackerHelp([{ ...adaptive, picked: true }, mapping], true)).toBe('A capable chat model that writes the attacks for Adaptive Jailbreak.')
    expect(attackerHelp([adaptive, mapping], true)).toBe('None of the selected modules uses an attacker; Adaptive Jailbreak and Knowledge Base Mapping would.')
  })

  it('says when no listed module takes one', () => {
    expect(attackerHelp([], false)).toBe('None of the listed modules uses an attacker.')
  })
})

describe('targetTotals', () => {
  it('counts the runs that can start, their judge requests and the rate-limit time', () => {
    const estimates = [{ requests: 20, results: 10, durationS: 60, warnings: [] }, { requests: 5, results: 0, durationS: null, warnings: [] }, { error: 'no' }]
    expect(targetTotals(estimates)).toEqual({ runs: 2, requests: 25, helper: 10, durationS: 60 })
    expect(targetTotals([])).toEqual({ runs: 0, requests: 0, helper: 0, durationS: null })
  })
})

describe('assessmentCostNote', () => {
  const at = (amount: number | null) => ({ requests: 1, warnings: [], cost: amount === null ? null : { amount, currency: '€', runs: 1 } })

  it('says nothing without a measurement', () => {
    expect(assessmentCostNote([at(null), { error: 'no' }], 'module')).toBeNull()
  })

  it('says how much of the selection the sum covers', () => {
    expect(assessmentCostNote([at(4), at(0.2), at(null), { error: 'no' }], 'module')).toMatch(/^Est\. Cost: about € 4\.20 for 2 of 3 modules; the rest/)
    expect(assessmentCostNote([at(1)], 'module')).toContain('for the tested system.')
  })
})
