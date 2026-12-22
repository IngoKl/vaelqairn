/** Pure helpers for file uploads in Manual Chat (a result whose ``meta.upload`` is set). */
import { asText } from './utils'

export interface UploadMeta {
  /** The id the target gave the file (``null`` when it gave none or the upload failed). */
  id: string | null
  filename: string
  content_type: string
  size: number
  sha256?: string
  [key: string]: unknown
}

const STANDARD = new Set(['id', 'filename', 'content_type', 'size', 'sha256'])

/** The upload a result records, or ``null`` for an ordinary message. */
export function uploadOf(r: { meta?: Record<string, unknown> | null }): UploadMeta | null {
  const u = r.meta?.upload
  if (!u || typeof u !== 'object' || Array.isArray(u)) return null
  const m = u as Record<string, unknown>
  return {
    ...m,
    id: asText(m.id) || null,
    filename: typeof m.filename === 'string' ? m.filename : 'file',
    content_type: typeof m.content_type === 'string' ? m.content_type : '',
    size: typeof m.size === 'number' ? m.size : 0,
  }
}

/** ``12.3 kB``: decimal units, as the backend labels uploads. */
export function fmtBytes(n: number): string {
  if (n < 1000) return `${n} B`
  if (n < 1_000_000) return `${(n / 1000).toFixed(1)} kB`
  return `${(n / 1_000_000).toFixed(1)} MB`
}

/** What the target reported beyond the file itself (e.g. ``chars``, ``blocked``), as label/value pairs. */
export function uploadDetails(u: UploadMeta): [string, string][] {
  return Object.entries(u)
    .filter(([k, v]) => !STANDARD.has(k) && v !== null && v !== undefined && typeof v !== 'object')
    .map(([k, v]) => [k, String(v)])
}
