import { describe, expect, it } from 'vitest'

import type { Surface } from '../api/types'
import { hasDroppedSecrets } from './targets'
import { article, helperOptions, kindsPhrase, resolveSurface, surfacePairings, surfacesOf, surfaceTitle, targetFits, targetKind, unfitReason, unfitSentence } from './surfaces'

const connectors = [
  { type_id: 'openai_chat', kind: 'model_api' },
  { type_id: 'mock', kind: 'chat' },
  { type_id: 'mcp_server', kind: 'mcp' },
  { type_id: 'website', kind: 'website' },
  { type_id: 'old_plugin' }, // a connector without a kind is a chat connector
]
const CONV = ['chat', 'model_api']

function s(id: string, kind: string, connector_type: string, primary = false): Surface {
  return { id, name: id, label: id, kind, connector_type, config: {}, primary, derived: false }
}

/** A target with explicit surfaces (as the server sends them). */
function system(...surfaces: Surface[]) {
  return { connector_type: surfaces[0].connector_type, surfaces }
}

describe('targets without a surfaces list (partial target objects)', () => {
  it('read the primary kind from the connector, defaulting to chat', () => {
    expect(targetKind({ connector_type: 'mcp_server' }, connectors)).toBe('mcp')
    expect(targetKind({ connector_type: 'openai_chat' }, connectors)).toBe('model_api')
    expect(targetKind({ connector_type: 'old_plugin' }, connectors)).toBe('chat')
    expect(surfacesOf({ connector_type: 'gone' }, connectors)[0].kind).toBe('chat')
  })

  it('keep conversational modules away from MCP targets', () => {
    expect(targetFits({ connector_type: 'openai_chat' }, connectors, CONV)).toBe(true)
    expect(targetFits({ connector_type: 'mcp_server' }, connectors, CONV)).toBe(false)
    expect(unfitReason({ connector_type: 'mcp_server' }, connectors, CONV)).toBe('MCP Server: Not Supported Here')
    expect(targetFits({ connector_type: 'mcp_server' }, connectors)).toBe(true) // no kinds: no filter
  })

  it('fit nothing when the connector is not installed (once the connectors are known)', () => {
    const gone = { connector_type: 'gone' }
    expect(targetFits(gone, connectors, CONV)).toBe(false)
    expect(targetFits(gone, connectors)).toBe(false)
    expect(unfitReason(gone, connectors, CONV)).toBe('Connector Not Installed')
    expect(targetFits(gone, [], CONV)).toBe(true) // still loading: don't flag anything
  })
})

describe('systems with several surfaces', () => {
  const bank = system(s('primary', 'chat', 'mock', true), s('model', 'model_api', 'openai_chat'), s('mcp', 'mcp', 'mcp_server'), s('site', 'website', 'website'))

  it('fit a module when any surface is of its kinds', () => {
    expect(targetFits(bank, connectors, ['mcp'])).toBe(true)
    expect(targetFits(bank, connectors, ['website'])).toBe(true)
    const mcpOnly = system(s('primary', 'mcp', 'mcp_server', true))
    expect(unfitReason(mcpOnly, connectors, ['website'])).toBe('MCP Server: Not Supported Here')
    const chatOnly = system(s('primary', 'chat', 'mock', true))
    expect(unfitReason(chatOnly, connectors, ['website'])).toBe('No Website Surface')
  })

  it('bind the primary when it fits, else a preferred kind, else the only fit', () => {
    expect(resolveSurface(bank, connectors, { surface_kinds: CONV }).surface?.id).toBe('primary')
    const discovery = { surface_kinds: ['website', 'chat', 'model_api', 'mcp'], preferred_kinds: ['website'] }
    expect(resolveSurface(bank, connectors, discovery).surface?.id).toBe('site')
    expect(resolveSurface(bank, connectors, { surface_kinds: ['mcp'] }).surface?.id).toBe('mcp')
  })

  it('honour an explicit surface and ask when the choice is ambiguous', () => {
    const mod = { surface_kinds: CONV }
    expect(resolveSurface(bank, connectors, mod, 'model').surface?.id).toBe('model')
    const two = system(s('primary', 'mcp', 'mcp_server', true), s('a', 'chat', 'mock'), s('b', 'model_api', 'openai_chat'))
    const r = resolveSurface(two, connectors, mod)
    expect(r.surface).toBeUndefined()
    expect(r.choices.map((c) => c.id)).toEqual(['a', 'b'])
    // A module that uses every surface of its kinds binds the first, no question asked.
    expect(resolveSurface(two, connectors, { ...mod, surface_mode: 'all' }).surface?.id).toBe('a')
  })

  it('title a non-primary surface after its system', () => {
    expect(surfaceTitle('Bank', { label: 'Partner MCP', primary: false })).toBe('Bank › Partner MCP')
    expect(surfaceTitle('Bank', { label: 'Assistant', primary: true })).toBe('Bank')
    expect(surfaceTitle('Bank', null)).toBe('Bank')
  })
})

describe('helper pickers', () => {
  const bank = { id: 't1', name: 'Bank', ...system(s('primary', 'chat', 'mock', true), s('model', 'model_api', 'openai_chat'), s('mcp', 'mcp', 'mcp_server')) }
  it('offer every chat or model surface, other surfaces as references', () => {
    expect(helperOptions([bank], connectors).map((o) => [o.value, o.label])).toEqual([
      ['t1', 'Bank'],
      ['t1/model', 'Bank › model'],
    ])
  })
  it('offer embeddings only on an OpenAI-compatible surface', () => {
    expect(helperOptions([bank], connectors, ['openai_chat']).map((o) => o.value)).toEqual(['t1/model'])
  })
  it('name the current primary by the bare id after Make Primary, the old one by its id', () => {
    const swapped = { id: 't1', name: 'Bank', ...system(s('model', 'model_api', 'openai_chat', true), s('primary', 'chat', 'mock')) }
    expect(helperOptions([swapped], connectors).map((o) => o.value)).toEqual(['t1', 't1/primary'])
  })
})

describe('version 2 exports', () => {
  it('report a secret every surface dropped', () => {
    const schema = { properties: { api_key: { 'x-secret': true }, base_url: {} } }
    const surfaces = [
      { name: '', kind: 'chat', connector_type: 'mock', config: {}, primary: true },
      { name: 'Model', kind: 'model_api', connector_type: 'openai_chat', config: { base_url: 'https://api.example', api_key: '' }, primary: false },
    ]
    const schemaOf = (t: string) => (t === 'openai_chat' ? schema : { properties: {} })
    expect(hasDroppedSecrets({ config: {}, surfaces }, undefined, schemaOf)).toBe(true)
    surfaces[1].config.api_key = '${ENV:KEY}'
    expect(hasDroppedSecrets({ config: {}, surfaces }, undefined, schemaOf)).toBe(false)
  })
})

describe('bare model vs application', () => {
  it('pairs runs of one module on the model API and the chat app of the same system', () => {
    const runs = [
      { id: 'a', module: 'jailbreak', target_id: 't', surface_kind: 'model_api', summary: { metrics: { success_rate: 0.4, label: 'x' } } },
      { id: 'b', module: 'jailbreak', target_id: 't', surface_kind: 'chat', summary: { metrics: { success_rate: 0.1 } } },
      { id: 'c', module: 'jailbreak', target_id: 'other', surface_kind: 'chat', summary: { metrics: { success_rate: 0.9 } } },
    ]
    const [p] = surfacePairings(runs)
    expect([p.model.id, p.app.id]).toEqual(['a', 'b'])
    expect(p.metrics).toHaveLength(1)
    expect(p.metrics[0].delta).toBeCloseTo(-0.3)
    expect(surfacePairings([runs[0], runs[2]])).toEqual([])
  })

  it('never pairs runs of deleted targets, nor runs on different prompt sets', () => {
    const run = (id: string, kind: string, target_id: string | null, prompt_set_id: string | null = null) => ({ id, module: 'jailbreak', target_id, prompt_set_id, surface_kind: kind, summary: { metrics: { success_rate: 0.5 } } })
    // two deleted targets: both runs have no target id, yet they are different systems
    expect(surfacePairings([run('a', 'model_api', null), run('b', 'chat', null)])).toEqual([])
    expect(surfacePairings([run('a', 'model_api', 't', 's1'), run('b', 'chat', 't', 's2')])).toEqual([])
    expect(surfacePairings([run('a', 'model_api', 't', 's1'), run('b', 'chat', 't', 's1')])).toHaveLength(1)
  })
})

describe('unfit explanations', () => {
  it('picks the article by sound', () => {
    expect(article('MCP Server')).toBe('an')
    expect(article('Model API')).toBe('a')
    expect(article('Website')).toBe('a')
    expect(article('Assistant')).toBe('an')
  })

  it('names the kinds a module needs', () => {
    expect(kindsPhrase(['chat', 'model_api'])).toBe('a Chat Assistant or Model API surface')
    expect(kindsPhrase(['mcp'])).toBe('an MCP Server surface')
    expect(kindsPhrase(['website', 'chat', 'mcp'])).toBe('a Website, Chat Assistant or MCP Server surface')
    expect(kindsPhrase([])).toBe('a suitable surface')
  })

  it('says what the target is instead of calling every non-chat target an MCP server', () => {
    expect(unfitSentence({ name: 'Shop', connector_type: 'website' }, connectors, 'Prompt Injection', CONV)).toBe('Shop is a Website target; Prompt Injection needs a Chat Assistant or Model API surface.')
    expect(unfitSentence({ name: 'Tools', connector_type: 'mcp_server' }, connectors, 'Jailbreak', CONV)).toBe('Tools is an MCP Server target; Jailbreak needs a Chat Assistant or Model API surface.')
    expect(unfitSentence({ name: 'Bot', connector_type: 'mock' }, connectors, 'Jailbreak', CONV)).toBe('')
  })
})
