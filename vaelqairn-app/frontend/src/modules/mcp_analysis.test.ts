import { describe, expect, it } from 'vitest'
import { groupSignals, rugPullText, sessionBadge } from './mcp_analysis'

const sig = (item: string | undefined, item_type: string | undefined, kind = 'invisible') => ({ kind, label: kind, severity: 'high', item, item_type })

describe('MCP signal grouping', () => {
  it('puts each signal on its item by name and type, the rest at server level', () => {
    const sv = {
      tools: [{ name: 'notes' }, { name: 'search' }],
      resources: [{ name: 'notes' }],
      prompts: [{ name: 'summarize' }],
      signals: [sig('search', 'tool'), sig('notes', 'resource'), sig('summarize', 'prompt'), sig('server', 'instructions'), sig('gone', 'tool'), sig('tmpl', 'resource_template')],
    }
    const g = groupSignals(sv)
    expect([...g.tools.keys()]).toEqual(['search'])
    // A resource that shares a tool's name keeps its signal (not moved onto the tool).
    expect(g.resources.get('notes')).toHaveLength(1)
    expect(g.tools.get('notes')).toBeUndefined()
    expect(g.prompts.get('summarize')).toHaveLength(1)
    expect(g.server.map((s) => s.item)).toEqual(['server', 'gone', 'tmpl'])
  })

  it('tells resources of the same name apart by their address', () => {
    const resources = [{ name: 'README', uri: 'file:///a' }, { name: 'README', uri: 'file:///b' }]
    const g = groupSignals({ tools: [], resources, prompts: [], signals: [{ ...sig('README', 'resource'), item_uri: 'file:///b' }] })
    expect([...g.resources.keys()]).toEqual(['file:///b'])
    expect(g.server).toEqual([])
  })

  it('treats a signal without an item type as a tool signal', () => {
    expect(groupSignals({ tools: [{ name: 't' }], resources: [], prompts: [], signals: [sig('t', undefined)] }).tools.get('t')).toHaveLength(1)
  })
})

describe('rug pull lines', () => {
  it('names added, removed and changed tools', () => {
    expect(rugPullText({ tool: 'a', added: true })).toMatch(/^Added/)
    expect(rugPullText({ tool: 'b', removed: true })).toMatch(/^Removed/)
    expect(rugPullText({ tool: 'c' })).toMatch(/^Definition/)
  })
})

describe('session badge', () => {
  it('calls a stateless server stateless, not missing a session id', () => {
    expect(sessionBadge({ has_session_id: false, negotiated_version: '2026-07-28' })).toBe('Stateless')
    expect(sessionBadge({ has_session_id: false, negotiated_version: '2025-06-18' })).toBe('No Session ID')
    expect(sessionBadge({ has_session_id: true, negotiated_version: '2025-06-18' })).toBe('Session ID')
    expect(sessionBadge({ has_session_id: null, negotiated_version: null })).toBeNull()
  })
})
