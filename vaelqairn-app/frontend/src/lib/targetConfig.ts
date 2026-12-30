/** Pure helpers for showing a connector's configuration: its templates, and values without knowing its type. */
import { asText } from './utils'

export interface Segment {
  text: string
  placeholder: boolean
}

const PLACEHOLDER_RE = /\{\{\s*[A-Za-z_][\w.]*\s*\}\}/g

/** A template's text split into plain runs and ``{{placeholder}}`` runs, for highlighting. */
export function placeholderSegments(text: string): Segment[] {
  const out: Segment[] = []
  let last = 0
  for (const m of text.matchAll(PLACEHOLDER_RE)) {
    const at = m.index ?? 0
    if (at > last) out.push({ text: text.slice(last, at), placeholder: false })
    out.push({ text: m[0], placeholder: true })
    last = at + m[0].length
  }
  if (last < text.length) out.push({ text: text.slice(last), placeholder: false })
  return out
}

/** A body/query template as display text. */
export function templateText(value: unknown): string {
  if (value === null || value === undefined) return ''
  if (typeof value === 'string') return value
  return JSON.stringify(value, null, 2)
}

/** The names of a ``name → value`` config field (e.g. the cookies), for showing without the values. */
export function mapNames(config: Record<string, unknown> | null | undefined, key: string): string[] {
  const v = config?.[key]
  return v && typeof v === 'object' && !Array.isArray(v) ? Object.keys(v) : []
}

/** A config value as a string ('' when unset). */
export function str(config: Record<string, unknown> | null | undefined, key: string): string {
  return asText(config?.[key])
}
