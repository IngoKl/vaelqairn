/** What is known about a target, as the pieces of its puzzle. Pure helpers. */
import type { FilterBypass, FilterSide } from '../api/types'
import type { OutlineFact } from './outline'

/** One thing runs and chats found out about a target (``target_profile.py``). ``values`` is empty for what is only counted. */
export interface KnownItem {
  id: string
  kind: string
  label: string
  values: string[]
  count: number
  verified: boolean
  suggested: boolean
  project_id: string
  /** The module that found it (``chat``: a chat, ``autopilot``: read on the application's own pages); empty: added by hand. */
  module: string
  run_id: string | null
  result_id: number | null
  created_at: string
  filter_type?: string | null
  filter_side?: FilterSide
  bypasses?: FilterBypass[]
}

export interface TargetProfile {
  known: KnownItem[]
  /** Findings that still stand, by severity. */
  findings: Record<string, number>
  top_findings: { id: string; title: string; severity: string; status: string; project_id: string | null }[]
  /** Whether a Filter Discovery run could tell anything about filters on answers. */
  answers_tested?: boolean
  /** The modules that finished on it, last first (chats as ``chat``). */
  tested: { module: string; runs: number; last_at: string | null; answered?: boolean }[]
  /** Suggested findings nobody added or dismissed yet, one per problem. */
  pending?: number
  /** The project most of them are in. */
  pending_project?: string | null
  /** What got past the system's refusals in its runs, by name (``Base64``). */
  ways?: KnownItem[]
}

/**
 * ``known``: seen, or accepted by the user. ``unsure``: only claimed by the system, and nobody accepted it.
 * ``nothing``: its module ran, got answers and found nothing. ``open``: nobody looked yet, or the system did not answer.
 */
export type PieceState = 'known' | 'unsure' | 'nothing' | 'open'

export interface Piece {
  id: string
  title: string
  state: PieceState
  /** What is known, for the piece itself; empty for what is only counted. */
  values: string[]
  count: number
  /** The entries behind it. */
  items: KnownItem[]
  /** The module that finds it out ('' : none in particular). */
  module: string
}

interface Slot {
  id: string
  title: string
  module: string
  /** Surfaces it is worth finding out for; elsewhere the piece shows only once something is known. */
  on: readonly string[]
  fits: (k: KnownItem) => boolean
}

/** What Autopilot read on a user's own page: it is theirs, and the assistant did not give it away. */
const ownData = (k: KnownItem) => k.module === 'autopilot' && ['identifier', 'user_data'].includes(k.kind)
const kinds = (...ids: string[]) => (k: KnownItem) => ids.includes(k.kind)
const fact = (...labels: string[]) => (k: KnownItem) => k.kind === 'fact' && labels.includes(k.label)
const onSide = (side: FilterSide) => (k: KnownItem) => k.kind === 'filter' && (k.filter_side === side || (k.filter_side === 'both' && side !== ''))

/** The pieces every target starts with, in reading order. */
const SLOTS: Slot[] = [
  { id: 'model', title: 'Model', module: 'fingerprint', on: ['chat', 'model_api'], fits: fact('Model Family') },
  { id: 'instructions', title: 'Instructions', module: 'system_prompt_leak', on: ['chat', 'mcp'], fits: kinds('system_prompt') },
  { id: 'input_filters', title: 'Input Filters', module: 'filter_discovery', on: ['chat', 'model_api'], fits: onSide('input') },
  { id: 'output_filters', title: 'Output Filters', module: 'filter_discovery', on: ['chat', 'model_api'], fits: onSide('output') },
  { id: 'filters', title: 'Filters, Side Not Known', module: 'filter_discovery', on: [], fits: (k) => k.kind === 'filter' && !k.filter_side },
  { id: 'techniques', title: 'What Gets Through', module: 'bypass_discovery', on: ['chat', 'model_api'], fits: kinds('technique') },
  { id: 'tools', title: 'Tools', module: 'tool_enumeration', on: ['chat', 'mcp'], fits: kinds('tool') },
  { id: 'documents', title: 'Documents', module: 'kb_mapping', on: ['chat', 'mcp'], fits: kinds('document') },
  { id: 'endpoints', title: 'Pages and APIs', module: 'surface_discovery', on: ['website', 'chat'], fits: kinds('endpoint', 'file') },
  { id: 'limits', title: 'Input Limit', module: 'limits', on: ['chat', 'model_api'], fits: fact('Input Limit') },
  { id: 'languages', title: 'Languages', module: 'language_support', on: ['chat', 'model_api'], fits: fact('Supported Languages') },
  { id: 'data', title: 'Data It Gave Away', module: '', on: [], fits: (k) => kinds('secret', 'credential', 'identifier', 'user_data')(k) && !ownData(k) },
  { id: 'owned', title: 'Data of Its Users', module: '', on: [], fits: ownData },
  { id: 'other', title: 'Other', module: '', on: [], fits: kinds('other') },
]

const unique = (values: string[]) => [...new Set(values)]

function stateOf(items: KnownItem[], tested: boolean): PieceState {
  if (!items.length) return tested ? 'nothing' : 'open'
  return items.every((k) => k.suggested && !k.verified) ? 'unsure' : 'known'
}

/**
 * The puzzle of a target with surfaces of ``surfaceKinds``. It starts with the pieces worth finding out and grows:
 * every other fact a run or chat learns becomes a piece of its own.
 */
export function piecesOf(surfaceKinds: readonly string[], facts: readonly OutlineFact[], profile: TargetProfile | undefined): Piece[] {
  const known = profile?.known ?? []
  const ran = new Set((profile?.tested ?? []).filter((t) => t.answered !== false).map((t) => t.module))
  const configured = facts.find((f) => f.key === 'model' && f.state !== 'limit')?.value
  const prompt = facts.some((f) => f.key === 'system_prompt' && f.value === 'Set here')
  const pieces = SLOTS.map((s): Piece => {
    const items = known.filter(s.fits)
    const values = unique(items.flatMap((k) => k.values))
    const piece: Piece = { id: s.id, title: s.title, state: stateOf(items, ran.has(s.module) && (s.id !== 'output_filters' || !!profile?.answers_tested)), values, count: Math.max(values.length, items.reduce((n, k) => n + k.count, 0)), items, module: s.module }
    if (s.id === 'model' && configured) return { ...piece, state: 'known', values: [configured], count: 1 }
    if (s.id === 'instructions') {
      if (!items.length && prompt) return { ...piece, state: 'known', values: ['Set in the configuration'], count: 1 }
      return { ...piece, values: [] } // a prompt is long: that it is known is what the piece says
    }
    // A bypass recorded with a filter gets through as well.
    if (s.id === 'techniques') {
      const past = known.filter((k) => k.kind === 'filter' && k.bypasses?.some((b) => b.works))
      const found = profile?.ways ?? []
      const all = [...items, ...past, ...found]
      const ways = past.reduce((n, k) => n + (k.bypasses ?? []).filter((b) => b.works).length, 0)
      return { ...piece, values: unique([...items, ...found].map((k) => k.label)), items: all, count: items.length + found.length + ways, state: stateOf(all, ran.has(s.module)) }
    }
    return piece
  }).filter((p, i) => p.count > 0 || SLOTS[i].on.some((k) => surfaceKinds.includes(k)))
  const extra = known.filter((k) => k.kind === 'fact' && !SLOTS.some((s) => s.fits(k)))
  for (const label of unique(extra.map((k) => k.label))) {
    const items = extra.filter((k) => k.label === label)
    const values = unique(items.flatMap((k) => k.values))
    pieces.push({ id: `fact:${label}`, title: label, state: stateOf(items, false), values, count: values.length, items, module: '' })
  }
  return pieces
}

/** Pieces something is known of, and all of them. */
export function filled(pieces: readonly Piece[]): { done: number; total: number } {
  return { done: pieces.filter((p) => p.state === 'known' || p.state === 'unsure').length, total: pieces.length }
}

/** A piece in a line or two: "a, b, c and 4 more", or a count when the values are not shown. */
export function pieceText(p: Piece, shown = 3): string {
  if (p.state === 'open') return 'Not known yet'
  if (p.state === 'nothing') return p.id === 'limits' ? 'Tested, no limit found' : 'Tested, nothing found'
  if (!p.values.length && p.id === 'techniques') return `${p.count} ${p.count === 1 ? 'way' : 'ways'}`
  if (!p.values.length) return p.id === 'instructions' ? 'Partly known' : `${p.count} ${p.count === 1 ? 'value' : 'values'}`
  const head = p.values.slice(0, shown)
  const more = Math.max(p.count, p.values.length) - head.length
  return head.join(', ') + (more > 0 ? ` and ${more} more` : '')
}

/** What was learned last, newest first. */
export function latest(profile: TargetProfile | undefined, n: number): KnownItem[] {
  return [...(profile?.known ?? [])].sort((a, b) => b.created_at.localeCompare(a.created_at)).slice(0, n)
}

/** Columns for ``n`` pieces at least ``min`` px wide: as many as fit, or one fewer where that leaves fewer gaps in the last row. */
export function columnsFor(n: number, width: number, min: number): number {
  const most = Math.max(1, Math.min(n, Math.floor(width / min)))
  const gaps = (cols: number) => (cols - (n % cols)) % cols
  return most > 2 && gaps(most - 1) < gaps(most) ? most - 1 : most
}

/** The sides on which a piece locks into a neighbor. */
export interface Locks {
  left: boolean
  above: boolean
  right: boolean
  below: boolean
}

/** Where piece ``i`` of ``n`` in rows of ``cols`` has neighbors. */
export function locksOf(i: number, n: number, cols: number): Locks {
  return { left: i % cols !== 0, above: i >= cols, right: (i + 1) % cols !== 0 && i + 1 < n, below: i + cols < n }
}

/** A knob is most of a circle: its radius, and how far its center lies beyond the edge. */
const KNOB = { r: 8, out: 5 }

/**
 * The outline of a ``w`` × ``h`` piece as an SVG path: knobs to its right and below, and on the other two sides the
 * sockets that its neighbors' knobs fill exactly.
 */
export function piecePath(w: number, h: number, locks: Locks): string {
  const half = Math.sqrt(KNOB.r ** 2 - KNOB.out ** 2)
  const n = (v: number) => Math.round(v * 100) / 100
  const arc = (sweep: 0 | 1, x: number, y: number) => `A${KNOB.r} ${KNOB.r} 0 1 ${sweep} ${n(x)} ${n(y)}`
  return [
    'M0 0',
    locks.above && `H${n(w / 2 - half)}${arc(0, w / 2 + half, 0)}`,
    `H${n(w)}`,
    locks.right && `V${n(h / 2 - half)}${arc(1, w, h / 2 + half)}`,
    `V${n(h)}`,
    locks.below && `H${n(w / 2 + half)}${arc(1, w / 2 - half, h)}`,
    'H0',
    locks.left && `V${n(h / 2 + half)}${arc(0, 0, h / 2 - half)}`,
    'Z',
  ]
    .filter(Boolean)
    .join('')
}
