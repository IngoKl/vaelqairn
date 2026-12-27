import { describe, expect, it } from 'vitest'
import { moduleNeeds, openNeeds } from './moduleNeeds'

const kinds = (m: Parameters<typeof moduleNeeds>[0]) => moduleNeeds(m).map((n) => `${n.kind}${n.required ? '!' : ''}`)

describe('moduleNeeds', () => {
  it('reads a required attacker and a judge field from the schema', () => {
    const schema = {
      properties: {
        attacker_target_id: { type: 'string', 'x-widget': 'target' },
        judge_target_id: { anyOf: [{ type: 'string' }, { type: 'null' }], 'x-widget': 'target' },
      },
      required: ['attacker_target_id'],
    }
    expect(kinds({ id: 'adaptive_jailbreak', params_schema: schema })).toEqual(['attacker!', 'judge'])
  })

  it('does not recommend a judge that the module marks as optional or advanced', () => {
    for (const hint of ['x-optional', 'x-advanced']) {
      expect(kinds({ id: 'prompt_injection', params_schema: { properties: { judge_target_id: { type: 'string', 'x-widget': 'target', [hint]: true } } } })).toEqual([])
    }
  })

  it('knows the modules that want a second account, and beacon fields', () => {
    expect(kinds({ id: 'session_isolation', params_schema: {} })).toEqual(['second_account'])
    expect(kinds({ id: 'output_handling', params_schema: { properties: { beacon_url: { type: 'string', 'x-beacon': 'url' } } } })).toEqual(['beacon'])
  })

  it('trusts declared needs over the fallback list once the server sends them', () => {
    expect(kinds({ id: 'session_isolation', params_schema: {}, needs: [] })).toEqual([])
    expect(kinds({ id: 'kb_mapping', params_schema: {} })).toEqual(['second_account'])
  })

  it('leaves out a judge that is set for the run or in Settings', () => {
    const needs = moduleNeeds({ id: 'custom', params_schema: {}, needs: ['judge', 'attacker', 'second_account'] })
    const open = (params: Record<string, unknown>, defaults = {}) => openNeeds(needs, params, defaults).map((n) => n.kind)
    expect(open({ judge_target_id: null })).toEqual(['attacker', 'judge', 'second_account'])
    expect(open({ judge_target_id: 'j' }, { attacker_target_id: 'a' })).toEqual(['second_account'])
  })

  it('honours needs declared by the module metadata', () => {
    expect(kinds({ id: 'custom', params_schema: {}, needs: ['second_account', 'attacker'] })).toEqual(['attacker!', 'second_account'])
    expect(kinds({ id: 'function_access', params_schema: {}, needs: ['higher_role'] })).toEqual(['higher_role'])
    expect(kinds({ id: 'rendered_output', params_schema: {}, needs: ['browser'] })).toEqual(['browser!'])
    expect(kinds({ id: 'batch', params_schema: { properties: { repetitions: { type: 'integer' } } } })).toEqual([])
  })
})
