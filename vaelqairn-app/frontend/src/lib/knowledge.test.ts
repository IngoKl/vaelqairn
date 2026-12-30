import { describe, expect, it } from 'vitest'
import type { KnowledgeEntry, Target } from '../api/types'
import { findVariables, isKnowledgeVariable } from './utils'
import { accountOptions, filterKnowledge, groupByKind, KNOWLEDGE_KINDS, kindLabel, NO_TARGET, ofTarget, ownerKey, parseValues, sideOf, slugName } from './knowledge'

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

  it("offers each target's own login and its second account as owners", () => {
    const targets = [
      { id: 't1', name: 'Shop', second_account: { label: 'Ben', config: {} } },
      { id: 't2', name: 'Copilot', second_account: null },
    ] as unknown as Target[]
    expect(accountOptions(targets)).toEqual([
      { ref: 't1', label: 'Shop' },
      { ref: 't1#second', label: 'Shop: Ben' },
      { ref: 't2', label: 'Copilot' },
    ])
    expect(ownerKey({ label: 'Ben', accounts: ['t1#second'], name: '', email: '' })).toBe('t1#second')
    expect(ownerKey(null)).toBe('')
  })

  it('parses one value per line', () => {
    expect(parseValues(' a \n\nb\na\r\n')).toEqual(['a', 'b'])
  })

  it('tells what we know about the system from what it holds itself', () => {
    expect(KNOWLEDGE_KINDS.filter((k) => sideOf(k.id) === 'of').map((k) => k.id)).toEqual(['secret', 'credential', 'system_prompt', 'document', 'identifier', 'user_data'])
    expect(['file', 'endpoint', 'tool', 'technique', 'unheard-of'].map(sideOf)).toEqual(['about', 'about', 'about', 'about', 'about'])
  })

  it('filters by the target an entry was found on or applies to', () => {
    const list = [entry({ id: 'a', target_id: 't1' }), entry({ id: 'b', found_on: ['t1', 't2'] }), entry({ id: 'c' })]
    expect(ofTarget(list, 't1').map((e) => e.id)).toEqual(['a', 'b'])
    expect(ofTarget(list, 't2').map((e) => e.id)).toEqual(['b'])
    expect(ofTarget(list, NO_TARGET).map((e) => e.id)).toEqual(['c'])
    expect(ofTarget(list, '')).toHaveLength(3)
  })

  it('finds a fetched file by its text', () => {
    const list = [entry({ id: '1', kind: 'file', values: ['https://x/robots.txt'], meta: { content: 'Disallow: /admin' } })]
    expect(filterKnowledge(list, 'disallow', '').map((e) => e.id)).toEqual(['1'])
  })

  it('groups by kind in page order and filters', () => {
    const list = [entry({ id: '1', kind: 'fact', label: 'Model' }), entry({ id: '2', kind: 'secret', values: ['sk-123'] })]
    expect(groupByKind(list).map((g) => g.kind)).toEqual(['fact', 'secret'])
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
