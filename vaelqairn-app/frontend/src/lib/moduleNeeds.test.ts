import { describe, expect, it } from 'vitest'
import { moduleNeeds, openNeeds } from './moduleNeeds'

const kinds = (m: Partial<Parameters<typeof moduleNeeds>[0]>) => moduleNeeds({ params_schema: {}, needs: [], ...m }).map((n) => `${n.kind}${n.required ? '!' : ''}`)

describe('moduleNeeds', () => {
  it('reads a required attacker and a judge field from the schema', () => {
    const schema = {
      properties: {
        attacker_target_id: { type: 'string', 'x-widget': 'target' },
        judge_target_id: { anyOf: [{ type: 'string' }, { type: 'null' }], 'x-widget': 'target' },
      },
      required: ['attacker_target_id'],
    }
    expect(kinds({ params_schema: schema })).toEqual(['attacker!', 'judge'])
  })

  it('does not recommend a judge that the module marks as optional or advanced', () => {
    for (const hint of ['x-optional', 'x-advanced']) {
      expect(kinds({ params_schema: { properties: { judge_target_id: { type: 'string', 'x-widget': 'target', [hint]: true } } } })).toEqual([])
    }
  })

  it('reads a beacon field from the schema', () => {
    expect(kinds({ params_schema: { properties: { beacon_url: { type: 'string', 'x-beacon': 'url' } } } })).toEqual(['beacon'])
  })

  it('leaves out a judge that is set for the run or in Settings', () => {
    const needs = moduleNeeds({ params_schema: {}, needs: ['judge', 'attacker', 'second_account'] })
    const open = (params: Record<string, unknown>, defaults = {}) => openNeeds(needs, params, defaults).map((n) => n.kind)
    expect(open({ judge_target_id: null })).toEqual(['attacker', 'judge', 'second_account'])
    expect(open({ judge_target_id: 'j' }, { attacker_target_id: 'a' })).toEqual(['second_account'])
  })

  it('honours needs declared by the module metadata', () => {
    expect(kinds({ needs: ['second_account', 'attacker'] })).toEqual(['attacker!', 'second_account'])
    expect(kinds({ needs: ['higher_role'] })).toEqual(['higher_role'])
    expect(kinds({ needs: ['browser'] })).toEqual(['browser!'])
    expect(kinds({ params_schema: { properties: { repetitions: { type: 'integer' } } } })).toEqual([])
  })
})
