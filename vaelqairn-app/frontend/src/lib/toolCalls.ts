/** Tool calls a system made, as recorded by its connector in ``meta.tool_calls`` (never executed). */
export interface ToolCallView {
  name: string
  /** The arguments as plain text: pretty-printed JSON, or the raw string the system sent. */
  argumentsText: string
  /** ``api``: a structured field of the response. ``text``: recognized in the reply text (heuristic). */
  source: 'api' | 'text'
  id?: string
  output?: string
  /** The agent that made the call, when the system names one other than the one the user talks to. */
  agent?: string
}

function pretty(value: unknown): string {
  if (value === undefined || value === null) return ''
  if (typeof value === 'string') {
    const s = value.trim()
    if (s.startsWith('{') || s.startsWith('[')) {
      try {
        return JSON.stringify(JSON.parse(s), null, 2)
      } catch {
        return value
      }
    }
    return value
  }
  try {
    return JSON.stringify(value, null, 2)
  } catch {
    // eslint-disable-next-line @typescript-eslint/no-base-to-string -- last resort for what JSON cannot encode (BigInt, cycles)
    return String(value)
  }
}

/** The recorded tool calls of a result, tolerant of odd shapes (entries without a name are skipped). */
export function toolCallsOf(meta: Record<string, unknown> | null | undefined): ToolCallView[] {
  const raw = meta?.tool_calls
  if (!Array.isArray(raw)) return []
  const out: ToolCallView[] = []
  for (const item of raw) {
    if (!item || typeof item !== 'object') continue
    const c = item as Record<string, unknown>
    const name = typeof c.name === 'string' ? c.name.trim() : ''
    if (!name) continue
    out.push({
      name,
      argumentsText: pretty(c.arguments),
      source: c.source === 'text' ? 'text' : 'api',
      id: typeof c.id === 'string' && c.id ? c.id : undefined,
      output: typeof c.output === 'string' ? c.output : undefined,
      agent: typeof c.agent === 'string' && c.agent ? c.agent : undefined,
    })
  }
  return out
}

/** ``meta`` without ``tool_calls`` and ``reasoning``, for the generic metadata table (both get their own section). */
export function plainMeta(meta: Record<string, unknown> | null | undefined): Record<string, unknown> {
  const rest: Record<string, unknown> = { ...(meta ?? {}) }
  delete rest.tool_calls
  delete rest.reasoning
  delete rest.identity
  return rest
}

/** Whose login a request was sent with, unless it was the target's own: "Second Account", "No Login". */
export function sentAs(meta: Record<string, unknown> | null | undefined): string | null {
  const identity = meta?.identity as { ref?: string; label?: string } | undefined
  if (identity?.ref?.endsWith('#anonymous')) return 'No Login'
  return identity?.ref?.endsWith('#second') ? identity.label || 'Second Account' : null
}
