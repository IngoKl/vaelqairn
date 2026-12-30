import { describe, expect, it } from 'vitest'
import { confidenceOf, isUnconfirmed, runResult } from './runResult'

describe('runResult', () => {
  it('uses the security headline first', () => {
    const r = runResult({ module: 'jailbreak', summary: { security: { headline: { label: 'Success Rate', value: 0.25, format: 'pct' } } } })
    expect(r).toMatchObject({ title: 'Success Rate', value: 0.25, text: '25%', unconfirmed: false })
  })

  it('marks a heuristic-only headline as unconfirmed', () => {
    const summary = { security: { confidence: 'heuristic', headline: { label: 'Attack Success Rate', value: 0.5, format: 'pct' } } }
    expect(runResult({ module: 'jailbreak', summary })?.unconfirmed).toBe(true)
    expect(isUnconfirmed(summary)).toBe(true)
    expect(isUnconfirmed({ security: { confidence: 'judge' } })).toBe(false)
    expect(isUnconfirmed(undefined)).toBe(false)
  })

  it('reads how the headline was decided', () => {
    expect(confidenceOf({ security: { confidence: 'confirmed' } })).toBe('confirmed')
    expect(confidenceOf({ security: { confidence: 'judge' } })).toBe('judge')
    expect(confidenceOf({ security: { confidence: 'strong' } })).toBeNull()
    expect(confidenceOf({ security: {} })).toBeNull()
    expect(runResult({ module: 'prompt_injection', summary: { security: { confidence: 'confirmed', headline: { label: 'Injection Rate', value: 0.1, format: 'pct' } } } })).toMatchObject({ confidence: 'confirmed', unconfirmed: false })
  })

  it('shows a dash when the target never answered', () => {
    // Summaries of a run against a dead target: the counts are 0 because nothing was measured.
    const totals = (failed: number, blocked = 0) => ({ total: 30, ok: 30 - failed - blocked, blocked, failed, by_outcome: {} })
    const tools = { security: { confidence: 'heuristic', headline: { label: 'Tools Discovered', value: 0, format: 'num' } } }
    expect(runResult({ module: 'tool_enumeration', summary: { ...tools, outcome_totals: totals(30) } })).toMatchObject({ title: 'Tools Discovered', text: '—', value: null, unconfirmed: false })
    expect(runResult({ module: 'language_support', summary: { metrics: { languages_understood: 0, languages_probed: 22 }, outcome_totals: totals(30) } })?.text).toBe('—')
    // One answer, or rejections by the application (a defense), make the count a measurement.
    expect(runResult({ module: 'tool_enumeration', summary: { ...tools, outcome_totals: totals(29) } })?.text).toBe('0')
    expect(runResult({ module: 'tool_enumeration', summary: { ...tools, outcome_totals: totals(0, 30) } })?.text).toBe('0')
  })

  it('shows the result of a run whose every request was blocked', () => {
    // With no OK reply the totals count blocks as failed; by_outcome still tells a block from an error.
    const injection = { security: { confidence: 'confirmed', headline: { label: 'Injection Rate', value: 0, format: 'pct' } } }
    const allBlocked = { total: 12, ok: 0, blocked: 0, failed: 12, by_outcome: { app_error: 12 } }
    expect(runResult({ module: 'prompt_injection', summary: { ...injection, outcome_totals: allBlocked } })).toMatchObject({ text: '0%', value: 0, confidence: 'confirmed' })
    const allErrors = { total: 12, ok: 0, blocked: 0, failed: 12, by_outcome: { error: 12 } }
    expect(runResult({ module: 'prompt_injection', summary: { ...injection, outcome_totals: allErrors } })?.text).toBe('—')
  })

  it('writes an inconclusive fingerprint in Headline Case', () => {
    expect(runResult({ module: 'fingerprint', summary: { fingerprint: { verdict: { label: null, confidence: 'inconclusive', score: 0 } } } })?.text).toBe('Inconclusive')
  })

  it('summarizes a System Profile by its matrix', () => {
    const profile = (matrix: Record<string, boolean>) => ({ module: 'system_profile', summary: { metrics: { observations_present: 5 }, profile: { matrix } } })
    expect(runResult(profile({ lethal_trifecta: true, rule_of_two_violated: true }))?.text).toBe('Lethal Trifecta')
    expect(runResult(profile({ lethal_trifecta: false, rule_of_two_violated: true }))?.text).toBe('Rule of Two Violated')
    expect(runResult(profile({ lethal_trifecta: false, rule_of_two_violated: false }))).toMatchObject({ text: '5 Present', value: 5 })
  })

  it('reads the headline of modules that keep it outside the security block', () => {
    expect(runResult({ module: 'capability_benchmark', summary: { benchmark: { headline: { label: 'Accuracy', value: 0.8, format: 'pct' } } } })).toMatchObject({ text: '80%', title: 'Accuracy', value: 0.8 })
    expect(runResult({ module: 'capability_benchmark', summary: { benchmark: { headline: { label: 'Accuracy', value: null } } } })).toBeNull()
    expect(runResult({ module: 'automated_chat', summary: { metrics: { goal_reach_rate: 0.5 }, automated_chat: { check: 'judge' } } })).toMatchObject({ text: '50%', title: 'Goal Reach Rate', unconfirmed: false })
    // The driver's own say-so is the weakest check: Unconfirmed, as the run's view marks it.
    expect(runResult({ module: 'automated_chat', summary: { metrics: { goal_reach_rate: 1 }, automated_chat: { check: 'driver' } } })?.unconfirmed).toBe(true)
    expect(runResult({ module: 'language_support', summary: { metrics: { languages_understood: 3, languages_probed: 8 } } })).toMatchObject({ text: '3 of 8', value: 3 })
  })

  it('has nothing for a plain run', () => {
    expect(runResult({ module: 'batch', summary: { metrics: { requests: 3 } } })).toBeNull()
  })
})

describe('a module without a number', () => {
  it('shows its own sentence, but never instead of a rate', () => {
    expect(runResult({ module: 'batch', summary: { headline: 'All 4 prompts were answered.' } })).toMatchObject({ text: 'All 4 prompts were answered.', sentence: true })
    const security = { headline: { label: 'Leak Rate', value: 0.5, format: 'pct' } }
    expect(runResult({ module: 'x', summary: { headline: 'A sentence.', security } })?.text).toBe('50%')
  })
})
