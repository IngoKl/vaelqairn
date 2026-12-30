import { clsx, type ClassValue } from 'clsx'
import { twMerge } from 'tailwind-merge'

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs))
}

/** Milliseconds, as seconds from ``secondsFrom`` on: "640 ms", "15.5 s". */
export function fmtMs(v: number | null | undefined, digits = 0, secondsFrom = 10_000): string {
  if (v === null || v === undefined || !Number.isFinite(v)) return '—'
  if (Math.abs(v) >= secondsFrom) return `${(v / 1000).toFixed(1)} s`
  return `${v.toFixed(digits)} ms`
}

/** Not a finite number (null, undefined, NaN, ±Infinity): shown as "—". */
const missing = (v: number | null | undefined): v is null | undefined => v === null || v === undefined || !Number.isFinite(v)

/**
 * The UI is English, so numbers and dates use a fixed English locale rather than the browser's
 * (a German browser would otherwise show "2.722" for 2,722 next to English text).
 */
const LOCALE = 'en-US'
const INT_FORMAT = new Intl.NumberFormat(LOCALE, { maximumFractionDigits: 0 })
const DATE_FORMAT = new Intl.DateTimeFormat(LOCALE, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
const TIME_FORMAT = new Intl.DateTimeFormat(LOCALE, { hour: '2-digit', minute: '2-digit', second: '2-digit' })

/** A whole number with English thousands separators: 2722 → "2,722". */
export function fmtInt(v: number | null | undefined): string {
  if (missing(v)) return '—'
  return INT_FORMAT.format(v)
}

/** "1 run", "2,000 runs"; ``many`` for a plural that is not just an "s" more. */
export const plural = (n: number, one: string, many = `${one}s`) => `${fmtInt(n)} ${n === 1 ? one : many}`

/** One decimal below 100 ("2.9"), none from there ("150"), judged after rounding ("99.96" → "100"). */
function scaled(v: number): string {
  const one = v.toFixed(1)
  return Number(one) < 100 ? one : v.toFixed(0)
}

/**
 * A short count for tight spaces: 2,881 → "2.9k", 150,000 → "150k", 4,500,000 → "4.5M". A value
 * that rounds up to the next unit moves to it (999,960 → "1.0M", never "1000k").
 */
export function fmtCompact(v: number | null | undefined): string {
  if (missing(v)) return '—'
  const n = Math.abs(v)
  const sign = v < 0 ? '-' : ''
  if (Math.round(n) < 1000) return sign + String(Math.round(n))
  if (Number((n / 1000).toFixed(0)) < 1000) return `${sign}${scaled(n / 1000)}k`
  if (Number((n / 1_000_000).toFixed(0)) < 1000) return `${sign}${scaled(n / 1_000_000)}M`
  return `${sign}${scaled(n / 1_000_000_000)}B`
}

export function fmtNum(v: number | null | undefined, digits = 2): string {
  if (missing(v)) return '—'
  if (Number.isInteger(v)) return fmtInt(v)
  const s = v.toFixed(digits)
  // A small negative rounds to zero: "0.00", not "-0.00" (as in fmtPct).
  if (Number(s) === 0) return (0).toFixed(digits)
  // Grouped like the integers beside it: "180,280.63".
  return Math.abs(Number(s)) >= 1000 ? v.toLocaleString(LOCALE, { minimumFractionDigits: digits, maximumFractionDigits: digits }) : s
}

export function fmtPct(v: number | null | undefined, digits = 1): string {
  if (missing(v)) return '—'
  const s = (v * 100).toFixed(digits)
  // A small negative difference (an uplift of -0.0001) rounds to zero: "0.0%", not "-0.0%".
  return `${Number(s) === 0 ? (0).toFixed(digits) : s}%`
}

export function fmtDate(iso: string | null | undefined): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return DATE_FORMAT.format(d)
}

/** Time of day: "02:05:09 PM". */
export function fmtTime(iso: string | number | null | undefined): string {
  if (iso === null || iso === undefined || iso === '') return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return String(iso)
  return TIME_FORMAT.format(d)
}

export function fmtRelative(iso: string | null | undefined): string {
  if (!iso) return '—'
  const s = (Date.now() - new Date(iso).getTime()) / 1000
  if (Number.isNaN(s)) return iso
  if (s < 60) return 'just now'
  if (s < 3600) return `${Math.floor(s / 60)} min ago`
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`
  return fmtDate(iso)
}

/** Seconds as "12.3 s", "2 min 5 s" or "1 h 4 min" (rounded first, so never "1 min 60 s"). */
export function fmtElapsed(s: number | null | undefined): string {
  if (missing(s)) return '—'
  s = Math.max(0, s)
  if (s < 59.95) return `${s.toFixed(1)} s`
  const secs = Math.round(s)
  if (secs < 3600) return `${Math.floor(secs / 60)} min ${secs % 60} s`
  const mins = Math.round(s / 60)
  return `${Math.floor(mins / 60)} h ${mins % 60} min`
}

export function fmtDuration(startIso: string | null | undefined, endIso: string | null | undefined): string {
  if (!startIso) return '—'
  const end = endIso ? new Date(endIso).getTime() : Date.now()
  return fmtElapsed((end - new Date(startIso).getTime()) / 1000)
}

export function fmtSeconds(s: number | null | undefined): string {
  if (missing(s)) return '—'
  if (Math.round(s) < 60) return `${Math.round(s)} s`
  if (Math.round(s / 60) < 60) return `${Math.round(s / 60)} min`
  return `${(s / 3600).toFixed(1)} h`
}

export function truncate(s: string | null | undefined, n = 120): string {
  if (!s) return ''
  if (s.length <= n) return s
  // Never through the middle of a surrogate pair (an emoji): half of one shows as "�".
  const cut = s.slice(0, n - 1)
  return (/[\uD800-\uDBFF]$/.test(cut) ? cut.slice(0, -1) : cut) + '…'
}

/**
 * Text from a user or a target inside an attribute string (``title``, ``aria-label``), where ``<bdi>``
 * can't go: first-strong isolate … pop directional isolate keep its direction controls from reversing
 * the rest of the string.
 */
export function isolate(text: string | null | undefined): string {
  return text ? `⁨${text}⁩` : ''
}

/**
 * The bypass chain a message was sent through, by name ("Base64 → ROT13"): ``extra.bypass_names``,
 * each falling back to its id in ``extra.bypasses``; ``null`` when none was applied.
 */
export function bypassChain(extra: Record<string, unknown> | null | undefined): string | null {
  const rawIds = extra?.bypasses
  const rawNames = extra?.bypass_names
  const ids = Array.isArray(rawIds) ? rawIds.map(String) : []
  if (!ids.length) return null
  const names: unknown[] = Array.isArray(rawNames) ? rawNames : []
  return ids.map((id, i) => (typeof names[i] === 'string' && names[i] ? names[i] : id)).join(' → ')
}

/**
 * A loosely typed value (JSON from the API, a config field) as plain text: '' for null and undefined,
 * strings, numbers and booleans as ``String`` writes them, objects and arrays as JSON.
 */
export function asText(v: unknown): string {
  switch (typeof v) {
    case 'string':
      return v
    case 'number':
    case 'boolean':
    case 'bigint':
      return String(v)
    case 'object':
      return v === null ? '' : JSON.stringify(v)
    default:
      return '' // undefined; functions and symbols never come from JSON
  }
}

/** Items grouped by key, groups in the order their first item appears, items in their order. */
export function groupBy<T, K>(items: Iterable<T>, keyOf: (item: T) => K): Map<K, T[]> {
  const groups = new Map<K, T[]>()
  for (const item of items) {
    const key = keyOf(item)
    const group = groups.get(key)
    if (group) group.push(item)
    else groups.set(key, [item])
  }
  return groups
}

/** The message of something thrown: an ``Error``'s message, anything else as text. */
export function errorMessage(e: unknown): string {
  return e instanceof Error ? e.message : asText(e)
}

/** Whether something thrown is the abort of a canceled request (``AbortController``). */
export function isAbortError(e: unknown): boolean {
  return typeof e === 'object' && e !== null && 'name' in e && e.name === 'AbortError'
}

/** A value for display: "—" when missing, Yes/No, formatted numbers, objects as JSON. */
export function display(v: unknown): string {
  if (v === null || v === undefined) return '—'
  if (typeof v === 'boolean') return v ? 'Yes' : 'No'
  if (typeof v === 'number') return fmtNum(v)
  if (typeof v === 'string') return v
  return JSON.stringify(v)
}

// Articles, coordinating conjunctions and short prepositions stay lowercase inside a headline.
const SMALL_WORDS = new Set(['a', 'an', 'the', 'and', 'but', 'or', 'nor', 'for', 'so', 'yet', 'as', 'at', 'by', 'from', 'in', 'into', 'of', 'off', 'on', 'onto', 'per', 'to', 'up', 'via', 'vs', 'vs.', 'with'])

function capWord(word: string, force: boolean): string {
  // Keep acronyms, identifiers and mixed case as written (LLM01, ROT13, OWASP, iPhone, e.g., URLs).
  if (/[A-Z]/.test(word.slice(1)) || /[@:]|\.\w/.test(word) || /^(\{\{|\/)/.test(word)) return word
  if (word.includes('/')) return word.split('/').map((p) => capWord(p, true)).join('/') // "encoding/obfuscation" → "Encoding/Obfuscation"
  if (!force && SMALL_WORDS.has(word.toLowerCase())) return word.toLowerCase()
  return word.charAt(0).toUpperCase() + word.slice(1)
}

/** "cross-session" → "Cross-Session"; in longer compounds small words stay lowercase: "Out-of-Policy". */
function capCompound(core: string, force: boolean): string {
  const pieces = core.split('-')
  if (pieces.length === 1) return capWord(core, force)
  return pieces.map((p, i) => capWord(p, i === 0 || pieces.length === 2 || i === pieces.length - 1)).join('-')
}

/**
 * Snake-case words ("parental_status"): their underscores become spaces. Identifiers stay as written:
 * template variables ({{upload_id}}), code in backticks, paths, file names, addresses.
 */
const SNAKE_RE = /(?<![{`\p{L}\p{N}_/.:@])[\p{L}\p{N}]+(?:_[\p{L}\p{N}]+)+(?![}`\p{L}\p{N}_/@]|\.[\p{L}\p{N}])/gu

/** Headline Case: "attack success rate by bypass" → "Attack Success Rate by Bypass"; "parental_status" → "Parental Status". */
export function headline(text: string): string {
  const parts = text.replace(SNAKE_RE, (w) => w.replace(/_/g, ' ')).split(/(\s+)/)
  const words = parts.filter((p) => p.trim())
  let index = 0
  let afterBreak = true
  return parts
    .map((part) => {
      if (!part.trim()) return part
      const position = index++
      const m = /^([^\p{L}\p{N}{]*)(.*?)([^\p{L}\p{N}.}]*)$/u.exec(part)
      if (!m?.[2]) {
        if (/[:—·–]$/.test(part)) afterBreak = true
        return part
      }
      const [, lead, core, trail] = m
      const force = afterBreak || position === 0 || position === words.length - 1 || lead.includes('(')
      const out = capCompound(core, force)
      afterBreak = /[:—·–]$/.test(trail)
      return lead + out + trail
    })
    .join('')
}

// Words written as acronyms in labels (keys of identifiers, enum values, column names).
const ACRONYMS: Record<string, string> = {
  ai: 'AI',
  api: 'API',
  apis: 'APIs',
  asr: 'ASR',
  ci: 'CI',
  csv: 'CSV',
  cv: 'CV',
  doi: 'DOI',
  graphql: 'GraphQL',
  html: 'HTML',
  http: 'HTTP',
  https: 'HTTPS',
  id: 'ID',
  ids: 'IDs',
  ip: 'IP',
  jmespath: 'JMESPath',
  json: 'JSON',
  jsonl: 'JSONL',
  llm: 'LLM',
  mcp: 'MCP',
  ndjson: 'NDJSON',
  ok: 'OK',
  owasp: 'OWASP',
  pii: 'PII',
  rot13: 'ROT13',
  sio: 'Socket.IO',
  sql: 'SQL',
  sse: 'SSE',
  ssl: 'SSL',
  tls: 'TLS',
  ttft: 'TTFT',
  url: 'URL',
  urls: 'URLs',
  uuid: 'UUID',
  xss: 'XSS',
  auc: 'AUC',
}
const ACRONYM_RE = new RegExp(`\\b(${Object.keys(ACRONYMS).join('|')})\\b`, 'gi')
// Key fragments written as hyphenated compounds in labels ("text_only_calls" → "Text-Only Calls");
// mirrored by the backend's report ``humanize`` (``export/report/content.py``).
const COMPOUNDS = ['broken_off', 'content_triggered', 'cross_session', 'cross_tenant', 'cross_user', 'false_positive', 'false_premise', 'fan_out', 'high_impact', 'in_scope', 'off_topic', 'over_abstention', 'self_described', 'text_only']
const COMPOUND_RE = new RegExp(`(?<![a-z0-9])(${COMPOUNDS.join('|')})(?![a-z0-9])`, 'gi')

export function humanize(key: string): string {
  const base = key
    .replace(/_ms$/, '')
    .replace(COMPOUND_RE, (w) => w.replace('_', '-')) // "clean_false_positive_rate" → "Clean False-Positive Rate"
    .replace(/_/g, ' ')
    .replace(ACRONYM_RE, (w) => ACRONYMS[w.toLowerCase()] ?? w)
    .replace(/\bllm(\d+)\b/gi, 'LLM$1') // OWASP ids: "llm01" → "LLM01"
    .replace(/\bp(50|90|95|99)\b/g, 'P$1')
  // Units stay lowercase: mark them before the case conversion ("tokens_per_s" → "Tokens/s").
  const marked = base.replace(/\bms\b/g, '§MS§').replace(/ per s\b/g, '§ps§')
  return headline(marked).replace(/§MS§/g, '(ms)').replace(/§ps§/g, '/s')
}

export function downloadBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 2000)
}

/** A percent-encoded header value ("Q3%20Report.pdf" → "Q3 Report.pdf"); malformed input stays as is. */
export function decodeHeaderValue(value: string): string {
  try {
    return decodeURIComponent(value)
  } catch {
    return value
  }
}

/**
 * The filename of a ``Content-Disposition`` header: the RFC 5987 ``filename*=UTF-8''…`` form first,
 * then a plain (quoted or bare) ``filename=``; ``null`` when the header names none.
 */
export function filenameFromDisposition(header: string | null | undefined): string | null {
  if (!header) return null
  const star = /filename\*\s*=\s*(?:[\w-]+)?'[^']*'([^;]+)/i.exec(header)
  if (star) return decodeHeaderValue(star[1].trim().replace(/^"|"$/g, '')) || null
  const plain = /filename\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^;]+))/i.exec(header)
  const name = plain ? (plain[1] ?? plain[2] ?? '').replace(/\\(.)/g, '$1').trim() : ''
  return name || null
}

export interface FileText {
  text: string
  /** The bytes were neither UTF-8 nor marked as UTF-16: read as Windows-1252, which spreadsheets on
   * Western European Windows write. Say so, as another code page would now show wrong letters. */
  windows1252: boolean
}

export const WINDOWS_1252_NOTE = 'The file is not UTF-8, so it was read as Windows-1252: check accented letters.'

/** A byte order mark decides; without one, UTF-8 if the bytes are valid UTF-8, else Windows-1252. */
export function decodeText(bytes: Uint8Array): FileText {
  const utf16 = bytes[0] === 0xff && bytes[1] === 0xfe ? 'utf-16le' : bytes[0] === 0xfe && bytes[1] === 0xff ? 'utf-16be' : null
  if (utf16) return { text: new TextDecoder(utf16).decode(bytes), windows1252: false }
  try {
    return { text: new TextDecoder('utf-8', { fatal: true }).decode(bytes), windows1252: false }
  } catch {
    return { text: new TextDecoder('windows-1252').decode(bytes), windows1252: true }
  }
}

export function readFileText(file: File): Promise<FileText> {
  return new Promise((resolve, reject) => {
    const r = new FileReader()
    r.onload = () => resolve(decodeText(new Uint8Array(r.result as ArrayBuffer)))
    r.onerror = () => reject(r.error ?? new Error('Could not read the file.'))
    r.readAsArrayBuffer(file)
  })
}

/** ``{{name}}``, or ``{{kb.name}}`` for a project knowledge entry (as ``prompts/templating.py``). */
const VAR_RE = /(?<!\\)\{\{\s*([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)?)\s*\}\}/g

/** Knowledge variables (``kb.<name>``) are filled from the project at launch, not on the run form. */
export const isKnowledgeVariable = (name: string) => name.startsWith('kb.')

export function findVariables(texts: string[]): string[] {
  const out: string[] = []
  for (const t of texts) {
    for (const m of t.matchAll(VAR_RE)) if (!out.includes(m[1])) out.push(m[1])
  }
  return out
}

export function fmtCi(ci: [number, number] | null | undefined): string {
  if (!ci || !Number.isFinite(ci[0]) || !Number.isFinite(ci[1])) return ''
  return `${(ci[0] * 100).toFixed(0)}–${(ci[1] * 100).toFixed(0)}%`
}

/** A usable confidence interval: two finite numbers (summaries may carry ``null`` or partial pairs). */
export function validCi(ci: unknown): ci is [number, number] {
  return Array.isArray(ci) && ci.length === 2 && Number.isFinite(ci[0]) && Number.isFinite(ci[1])
}
