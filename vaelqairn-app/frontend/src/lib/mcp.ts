import type { McpInspect } from '../api/types'

/** Compact status badges for an MCP inspection result (Headline Case labels and values). */
export function mcpInspectBadges(mcp: McpInspect): { label: string; value: string }[] {
  if (!mcp.ok) return []
  const badges: { label: string; value: string }[] = []
  if (mcp.handshake_ms != null) badges.push({ label: 'Handshake', value: `${Math.round(mcp.handshake_ms)} ms` })
  if (mcp.protocol_version) badges.push({ label: 'Protocol', value: mcp.handshake ? `${mcp.protocol_version} (${mcp.handshake})` : mcp.protocol_version })
  if (mcp.capabilities?.length) badges.push({ label: 'Capabilities', value: mcp.capabilities.join(', ') })
  badges.push({ label: 'Session ID', value: mcp.session_id ? 'Present' : 'None' })
  badges.push({ label: 'Auth Sent', value: mcp.auth_sent ? 'Yes' : 'No' })
  if (mcp.counts) {
    const n = (count: number, word: string) => `${count} ${word}${count === 1 ? '' : 's'}`
    badges.push({ label: 'Inventory', value: `${n(mcp.counts.tools, 'tool')} · ${n(mcp.counts.resources, 'resource')} · ${n(mcp.counts.prompts, 'prompt')}` })
  }
  return badges
}

/** A one-line label for the server: name, title and version, whichever are present. */
export function mcpServerLabel(mcp: McpInspect): string {
  const s = mcp.server ?? {}
  return [s.name, s.title, s.version].filter(Boolean).join(' · ') || 'Unknown Server'
}
