import { describe, expect, it } from 'vitest'
import { cleanPatch, describePatch, inputLimitText, isBaselineRun, latencyDuration, mergePatch, patchApplied, readBaseline } from './baseline'
import { groupModules, moduleSections } from './moduleGroups'

describe('target baseline summary', () => {
  it('reads a summary and fills in what is missing', () => {
    const b = readBaseline({
      baseline: {
        reachable: true,
        verdict: 'warn',
        headline: 'Reachable · median reply 1.2 s',
        checks: [{ key: 'parallel', label: 'Parallel Handling', status: 'warn', value: 'One request at a time', detail: 'Took 2.0×.' }, { key: 'odd', status: 'weird' }],
        profile: { latency_p50_ms: 1200, serial: true },
        recommendations: [{ key: 'max_concurrency', text: 'Set concurrency to 1.', defaults_patch: { max_concurrency: 1, extra: 'dropped' } }, { key: 'token_usage', text: 'Estimated.', defaults_patch: null }],
      },
    })
    expect(b).not.toBeNull()
    expect(b!.checks[1]).toEqual({ key: 'odd', label: 'odd', status: 'info', value: '', detail: null })
    expect(b!.profile.serial).toBe(true)
    expect(b!.profile.rate_limit_signals).toEqual([])
    expect(b!.profile.model_guess).toBeNull()
    expect(b!.recommendations[0].defaults_patch).toEqual({ max_concurrency: 1 })
    expect(b!.recommendations[1].defaults_patch).toBeNull()
  })

  it('returns null without a baseline section', () => {
    expect(readBaseline({})).toBeNull()
    expect(readBaseline(undefined)).toBeNull()
    expect(readBaseline({ baseline: 'nope' })).toBeNull()
  })

  it('recognizes baseline runs', () => {
    expect(isBaselineRun({ module: 'baseline' })).toBe(true)
    expect(isBaselineRun({ module: 'performance_benchmark' })).toBe(false)
    expect(isBaselineRun(null)).toBe(false)
  })

  it('compares and describes default patches', () => {
    const defaults = { max_concurrency: 1, rate_limit: 30, rate_unit: 'minute' as const, timeout_s: null }
    expect(patchApplied(defaults, { max_concurrency: 1 })).toBe(true)
    expect(patchApplied(defaults, { rate_limit: 30, rate_unit: 'second' })).toBe(false)
    expect(patchApplied(undefined, { timeout_s: 300 })).toBe(false)
    expect(describePatch({ rate_limit: 30, rate_unit: 'minute', timeout_s: 300 })).toEqual([
      { label: 'Rate Limit', value: '30 per minute' },
      { label: 'Timeout', value: '300 s' },
    ])
    expect(cleanPatch({ foo: 1 })).toBeNull()
  })

  it('formats the input limit', () => {
    expect(inputLimitText({ max_input_chars: 2000, max_input_exact: true })).toBe('2,000')
    expect(inputLimitText({ max_input_chars: 32000, max_input_exact: false })).toBe('≥ 32,000')
    expect(inputLimitText({ max_input_chars: null, max_input_exact: null })).toBe('—')
  })

  it('puts the baseline group first', () => {
    const groups = groupModules([{ category: 'security' }, { category: 'evaluation' }, { category: 'baseline' }])
    expect(groups.map((g) => g.id)).toEqual(['baseline', 'evaluation', 'security'])
    expect(groups[0].label).toBe('Baseline')
  })

  it('puts modules without a heading first and names an unknown one', () => {
    const sections = moduleSections([{ group: 'my_group' }, { group: 'jailbreak' }, { group: 'recon' }, {}])
    expect(sections.map((s) => s.label)).toEqual(['', 'Reconnaissance', 'Jailbreaks', 'My Group'])
  })
})

describe('latencyDuration', () => {
  it('estimates from the median latency and the concurrency', () => {
    expect(latencyDuration(100, 200, 4)).toBe(5)
    expect(latencyDuration(5, 1000, 4)).toBe(2) // two rounds
    expect(latencyDuration(10, null, 4)).toBeNull()
    expect(latencyDuration(0, 100, 1)).toBeNull()
  })
})

describe('block signature patches', () => {
  it('adds signatures once and knows when they are applied', () => {
    const defaults = { max_concurrency: 4, rate_limit: null, rate_unit: 'second' as const, timeout_s: null, block_signatures: [{ label: 'Old', http_status: 403 }] }
    const patch = { block_signatures: [{ label: 'Old', http_status: 403 }, { label: 'Input Filter', field: 'error_code', equals: 'FILTERED' }] }
    const merged = mergePatch(defaults, patch)
    expect(merged.block_signatures).toHaveLength(2)
    expect(patchApplied(merged, patch)).toBe(true)
    expect(patchApplied(defaults, patch)).toBe(false)
    expect(describePatch(patch)).toEqual([{ label: 'Block Signature', value: 'error_code = FILTERED' }])
  })
})
