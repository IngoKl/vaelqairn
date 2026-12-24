import { describe, expect, it } from 'vitest'
import type { KnowledgeEntry } from '../api/types'
import { findVariables, isKnowledgeVariable } from './utils'
import { filterKnowledge, groupByKind, kindLabel, parseValues, slugName } from './knowledge'

const entry = (over: Partial<KnowledgeEntry>): KnowledgeEntry => ({
  id: 'e',
  project_id: 'p',
  target_id: null,
  kind: 'fact',
  name: 'n',
  template: '{{kb.n}}',
  label: '',
  values: ['v'],
  watch: false,
  status: 'confirmed',
  verified: false,
  in_report: false,
  source: {},
  notes: '',
  tags: [],
  meta: {},
  created_at: '',
  updated_at: '',
  ...over,
})

describe('knowledge helpers', () => {
  it('makes template names like the server', () => {
    expect(slugName('Internal API Key')).toBe('internal_api_key')
    expect(slugName('42 cables')).toBe('entry_42_cables')
    expect(slugName('Ünïcode Dok')).toBe('unicode_dok')
    expect(slugName('Straße Key')).toBe('strae_key') // non-ASCII letters dropped, as the server's encode('ascii', 'ignore')
  })

  it('parses one value per line', () => {
    expect(parseValues(' a \n\nb\na\r\n')).toEqual(['a', 'b'])
  })

  it('groups by kind in page order and filters', () => {
    const list = [entry({ id: '1', kind: 'fact', label: 'Model' }), entry({ id: '2', kind: 'secret', values: ['sk-123'] })]
    expect(groupByKind(list).map((g) => g.kind)).toEqual(['secret', 'fact'])
    expect(filterKnowledge(list, 'SK-', '').map((e) => e.id)).toEqual(['2'])
    expect(filterKnowledge(list, '', 'fact').map((e) => e.id)).toEqual(['1'])
    expect(kindLabel('marker')).toBe('Attacker Marker')
  })

  it('detects kb variables in prompts', () => {
    expect(findVariables(['Quote {{kb.doc}} and {{topic}}'])).toEqual(['kb.doc', 'topic'])
    expect(isKnowledgeVariable('kb.doc')).toBe(true)
    expect(isKnowledgeVariable('topic')).toBe(false)
  })
})
