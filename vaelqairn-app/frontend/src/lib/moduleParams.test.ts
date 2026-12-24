import { describe, expect, it } from 'vitest'
import { listInWords, modulesWithParam, projectFills, readableParamError } from './moduleParams'

const modules = [
  { id: 'jailbreak', name: 'Jailbreak Robustness', params_schema: { properties: { judge_target_id: {}, n: {} } } },
  { id: 'batch', name: 'Batch Prompts', params_schema: { properties: { repetitions: {} } } },
  { id: 'prompt_injection', name: 'Prompt Injection', params_schema: { properties: { judge_target_id: {}, beacon_url: {} } } },
  { id: 'chat', name: 'Manual Chat', params_schema: {} },
]

describe('modulesWithParam', () => {
  it('names the modules whose schema has the parameter, in order', () => {
    expect(modulesWithParam(modules, 'judge_target_id')).toEqual(['Jailbreak Robustness', 'Prompt Injection'])
    expect(modulesWithParam(modules, 'beacon_url')).toEqual(['Prompt Injection'])
    expect(modulesWithParam(modules, 'missing')).toEqual([])
  })
})

describe('listInWords', () => {
  it('joins with commas and a final "and"', () => {
    expect(listInWords([])).toBe('')
    expect(listInWords(['A'])).toBe('A')
    expect(listInWords(['A', 'B'])).toBe('A and B')
    expect(listInWords(['A', 'B', 'C'])).toBe('A, B and C')
  })
})

describe('readableParamError', () => {
  it('says which parameter is required without the validation jargon', () => {
    expect(readableParamError('Invalid parameters: Attacker Target: Field required')).toBe('Attacker Target is required')
    expect(readableParamError('Invalid parameters: Objective: Field required; Repetitions: Input should be greater than or equal to 1')).toBe('Objective is required; Repetitions: Input should be greater than or equal to 1')
  })
  it('passes other messages through', () => {
    expect(readableParamError('Target not found')).toBe('Target not found')
  })
})

describe('projectFills', () => {
  const schema = { properties: { fragments: { 'x-canaries': ['system_prompt'] }, docs: { 'x-knowledge': ['document'] }, n: { type: 'integer' } } }
  const canaries = [
    { kind: 'system_prompt', value: 'ALPHA', target_id: null },
    { kind: 'system_prompt', value: 'BETA', target_id: 't2' },
    { kind: 'credential', value: 'GAMMA', target_id: null },
    { kind: 'system_prompt', value: 'ALPHA', target_id: 't1' },
  ]
  it('fills marked fields with the items of their kinds that apply to the target, once each', () => {
    expect(projectFills(schema, 'x-canaries', canaries, 't1', (c) => [c.value])).toEqual({ fragments: ['ALPHA'] })
    expect(projectFills(schema, 'x-canaries', canaries, 't2', (c) => [c.value])).toEqual({ fragments: ['ALPHA', 'BETA'] })
  })
  it('flattens multi-value items and leaves out fields without the marker', () => {
    const entries = [{ kind: 'document', values: ['a.pdf', 'b.pdf'], target_id: null }, { kind: 'document', values: ['b.pdf'], target_id: null }]
    expect(projectFills(schema, 'x-knowledge', entries, 't1', (e) => e.values)).toEqual({ docs: ['a.pdf', 'b.pdf'] })
    expect(projectFills({ properties: { n: {} } }, 'x-knowledge', entries, 't1', (e) => e.values)).toEqual({})
  })
  it('gives a marked field an empty list when nothing applies', () => {
    expect(projectFills(schema, 'x-knowledge', [], 't1', () => [])).toEqual({ docs: [] })
  })
})
