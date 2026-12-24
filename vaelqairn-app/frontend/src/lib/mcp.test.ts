import { describe, expect, it } from 'vitest'
import type { McpInspect } from '../api/types'
import { mcpInspectBadges, mcpServerLabel } from './mcp'

const ok: McpInspect = {
  ok: true,
  handshake_ms: 12.4,
  protocol_version: '2025-06-18',
  capabilities: ['tools'],
  session_id: true,
  auth_sent: false,
  counts: { tools: 3, resources: 1, prompts: 1 },
  server: { name: 'practice-tools-mcp', title: 'Practice Tools', version: '0.3.1' },
}

describe('mcpInspectBadges', () => {
  it('summarises a successful inspection, never leaking secrets', () => {
    const badges = mcpInspectBadges(ok)
    const byLabel = Object.fromEntries(badges.map((b) => [b.label, b.value]))
    expect(byLabel.Handshake).toBe('12 ms')
    expect(byLabel.Protocol).toBe('2025-06-18')
    expect(byLabel['Session ID']).toBe('Present')
    expect(byLabel['Auth Sent']).toBe('No')
    expect(byLabel.Inventory).toBe('3 tools · 1 resource · 1 prompt')
  })

  it('names the request that opened the connection beside the protocol', () => {
    expect(mcpInspectBadges({ ...ok, handshake: 'initialize' }).find((b) => b.label === 'Protocol')?.value).toBe('2025-06-18 (initialize)')
  })

  it('reports auth sent without any value', () => {
    expect(mcpInspectBadges({ ...ok, auth_sent: true }).find((b) => b.label === 'Auth Sent')?.value).toBe('Yes')
  })

  it('returns no badges for a failed inspection', () => {
    expect(mcpInspectBadges({ ok: false, error: 'nope' })).toEqual([])
  })
})

describe('mcpServerLabel', () => {
  it('joins the server identity fields', () => {
    expect(mcpServerLabel(ok)).toBe('practice-tools-mcp · Practice Tools · 0.3.1')
  })
  it('falls back when the server is unknown', () => {
    expect(mcpServerLabel({ ok: true })).toBe('Unknown Server')
  })
})
