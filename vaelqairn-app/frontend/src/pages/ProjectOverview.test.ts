import { describe, expect, it } from 'vitest'
import { moduleMadeFor } from './ProjectOverview'

describe('moduleMadeFor', () => {
  // In the server's order: discovery, which also accepts an MCP server, comes first.
  const modules = [
    { id: 'surface_discovery', interactive: false, surface_kinds: ['website', 'chat', 'model_api', 'mcp'], preferred_kinds: ['website'] },
    { id: 'mcp_analysis', interactive: false, surface_kinds: ['mcp', 'chat', 'model_api', 'website'], preferred_kinds: ['mcp'] },
  ]

  it('offers the module made for the kind, not the first that accepts it', () => {
    expect(moduleMadeFor('mcp', modules)?.id).toBe('mcp_analysis')
    expect(moduleMadeFor('website', modules)?.id).toBe('surface_discovery')
  })

  it('falls back to one that accepts the kind', () => {
    expect(moduleMadeFor('mcp', modules.slice(0, 1))?.id).toBe('surface_discovery')
    expect(moduleMadeFor('other', modules)).toBeUndefined()
  })
})
