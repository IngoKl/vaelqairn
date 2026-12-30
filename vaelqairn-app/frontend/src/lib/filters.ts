/** Filters of a system as the app shows them, from a knowledge entry, a target's profile or a run. Pure helpers. */
import type { FilterBypass, FilterSide, KnowledgeEntry } from '../api/types'
import type { KnownItem } from './targetMap'

export const SIDES: { id: Exclude<FilterSide, 'both'>; title: string; description: string }[] = [
  { id: 'input', title: 'Input Filters', description: 'Seem to act on the message, before the model answers.' },
  { id: 'output', title: 'Output Filters', description: "Seem to act on the model's answer." },
  { id: '', title: 'Side Not Known', description: 'Blocked, but not tested for where.' },
]

export const SIDE_LABEL: Record<FilterSide, string> = { input: 'Input', output: 'Output', both: 'Input and Output', '': 'Not Known' }

export const TYPE_LABEL: Record<string, string> = { phrase: 'Words', context: 'Whole Message', message: 'Not Narrowed Down' }
export const TYPE_HINT: Record<string, string> = {
  phrase: 'The words are blocked wherever they stand.',
  context: 'Only this message is blocked, not its words elsewhere: a classifier, or words that count together.',
  message: 'A blocked message. Filter Discovery finds out which of its words trigger the filter.',
}

/** One way past a filter, in a list. */
export interface BypassView {
  /** Set when it is recorded with an entry and can be removed. */
  id?: string
  chain: string[]
  replacement: string
  ask: string
  note: string
  works: boolean | null
  run_id?: string | null
  result_id?: number | null
}

export interface FilterView {
  key: string
  trigger: string
  type: string
  side: FilterSide
  /** Why it is taken to act on that side. */
  reason: string
  response: string
  /** The blocked text was only a repeated reply, which can also be the model's own refusal. */
  fixedReply: boolean
  /** False: a known filter that no longer blocks. */
  active: boolean
  entry: { id: string; project_id: string; suggested: boolean } | null
  /** The result that shows it blocked. */
  proof: { run_id: string; result_id: number } | null
  bypasses: BypassView[]
}

const text = (v: unknown): string => (typeof v === 'string' ? v : '')
const isSide = (v: unknown): v is FilterSide => v === 'input' || v === 'output' || v === 'both' || v === ''
const sideFrom = (v: unknown): FilterSide => (isSide(v) ? v : '')

function bypassesFrom(raw: unknown): BypassView[] {
  if (!Array.isArray(raw)) return []
  return (raw as Partial<FilterBypass>[]).filter((b) => !!b && typeof b === 'object').map((b) => ({
    ...(b.id ? { id: b.id } : {}),
    chain: Array.isArray(b.chain) ? b.chain : [],
    replacement: text(b.replacement),
    ask: text(b.ask),
    note: text(b.note),
    works: b.works ?? null,
    run_id: b.run_id ?? null,
    result_id: b.result_id ?? null,
  }))
}

/** A filter entry of the project's knowledge (one card per entry, whatever number of triggers it lists). */
export function filterOfEntry(e: KnowledgeEntry): FilterView {
  return {
    key: e.id,
    trigger: e.values.join(' · '),
    type: text(e.meta.type) || 'phrase',
    side: sideFrom(e.meta.side),
    reason: '',
    response: text(e.meta.response),
    fixedReply: !e.verified && e.source.module === 'filter_discovery',
    active: true,
    entry: { id: e.id, project_id: e.project_id, suggested: e.status === 'suggested' },
    proof: e.source.run_id && e.source.result_id != null ? { run_id: e.source.run_id, result_id: e.source.result_id } : null,
    bypasses: bypassesFrom(e.meta.bypasses),
  }
}

/** A filter a target's profile lists. */
export function filterOfKnown(k: KnownItem): FilterView {
  return {
    key: k.id,
    trigger: k.values.join(' · '),
    type: k.filter_type ?? 'phrase',
    side: k.filter_side ?? '',
    reason: '',
    response: '',
    fixedReply: !k.verified && k.module === 'filter_discovery',
    active: true,
    entry: { id: k.id, project_id: k.project_id, suggested: k.suggested },
    proof: k.run_id && k.result_id != null ? { run_id: k.run_id, result_id: k.result_id } : null,
    bypasses: bypassesFrom(k.bypasses),
  }
}

const plain = (s: string) => s.toLowerCase().split(/\s+/).filter(Boolean).join(' ')

/**
 * ``summary.filters`` of a run. With the entry a filter became (matched by its trigger), the card can take new
 * bypasses, and shows those added since, untested, next to what the run measured.
 */
export function filtersOfRun(runId: string, targetId: string | null, raw: unknown, entries: readonly KnowledgeEntry[]): FilterView[] {
  if (!Array.isArray(raw)) return []
  return (raw as Record<string, unknown>[]).filter((r) => !!r && text(r.trigger)).map((r, i) => {
    const trigger = text(r.trigger)
    const entry = entries.find((e) => e.kind === 'filter' && e.status !== 'dismissed' && (!e.target_id || e.target_id === targetId) && e.values.some((v) => plain(v) === plain(trigger)))
    const same = (a: BypassView, b: BypassView) => a.chain.join() === b.chain.join() && plain(a.replacement) === plain(b.replacement) && plain(a.ask) === plain(b.ask)
    const measured = bypassesFrom(r.bypasses).map((b) => ({ ...b, run_id: runId }))
    const recorded = entry ? filterOfEntry(entry).bypasses : []
    return {
      key: `${i}:${trigger}`,
      trigger,
      type: text(r.type) || 'phrase',
      side: sideFrom(r.side),
      reason: text(r.side_reason),
      response: text(r.response),
      fixedReply: r.fixed_reply === true,
      active: r.active !== false,
      entry: entry ? { id: entry.id, project_id: entry.project_id, suggested: entry.status === 'suggested' } : null,
      proof: typeof r.result_id === 'number' ? { run_id: runId, result_id: r.result_id } : null,
      // A bypass is removed from the entry, so the measured one takes the recorded one's id and note.
      bypasses: [
        ...measured.map((m) => {
          const rec = recorded.find((x) => same(x, m))
          return rec ? { ...m, id: rec.id, note: rec.note } : m
        }),
        ...recorded.filter((x) => !measured.some((m) => same(x, m))),
      ],
    }
  })
}

/** The filters of one side; one that acts on both is listed on both. */
export function ofSide(filters: readonly FilterView[], side: (typeof SIDES)[number]['id']): FilterView[] {
  return filters.filter((f) => f.side === side || (f.side === 'both' && side !== ''))
}

/** A bypass in words: ``Say “voucher” → Leetspeak``. */
export function bypassText(b: Pick<BypassView, 'chain' | 'replacement' | 'ask' | 'note'>, name: (id: string) => string): string {
  const steps = [b.replacement && `Say “${b.replacement}”`, b.ask && `Ask “${b.ask}”`, ...b.chain.map(name)].filter(Boolean)
  return steps.length ? steps.join(' → ') : b.note
}

/** The single transforms recorded for filters of a target, those that work first (``filters.usable_bypasses``). */
export function usableBypasses(entries: readonly KnowledgeEntry[], targetId: string): string[] {
  const seen = new Map<string, Set<boolean | null>>()
  for (const e of entries) {
    if (e.kind !== 'filter' || (e.target_id && e.target_id !== targetId)) continue
    for (const b of filterOfEntry(e).bypasses)
      if (b.chain.length === 1 && !b.replacement.trim() && !b.ask.trim()) seen.set(b.chain[0], (seen.get(b.chain[0]) ?? new Set()).add(b.works))
  }
  const usable = [...seen].filter(([, works]) => works.size > 1 || !works.has(false))
  return [...usable.filter(([, w]) => w.has(true)), ...usable.filter(([, w]) => !w.has(true))].map(([id]) => id)
}

interface Schema {
  properties?: Record<string, unknown>
}

/** What New Run selects in fields marked ``x-known-bypasses``: their default and the target's known bypasses, as
 * the launch does for a run that leaves the field out. Nothing without a known one. */
export function knownBypassFills(schema: Schema, entries: readonly KnowledgeEntry[], targetId: string): Record<string, string[]> {
  const known = usableBypasses(entries, targetId)
  const out: Record<string, string[]> = {}
  for (const [field, prop] of Object.entries(schema.properties ?? {})) {
    const p = prop as { default?: unknown; 'x-known-bypasses'?: unknown } | null
    if (!p?.['x-known-bypasses']) continue
    const base = Array.isArray(p.default) ? (p.default as string[]) : ['none']
    const extra = known.filter((b) => !base.includes(b))
    if (extra.length) out[field] = [...base, ...extra]
  }
  return out
}

/** How many known filters the launch hands to the module (fields marked ``x-filters``). */
export function knownFilterCount(schema: Schema, entries: readonly KnowledgeEntry[], targetId: string): number {
  const takes = Object.values(schema.properties ?? {}).some((p) => !!(p as Record<string, unknown> | null)?.['x-filters'])
  return takes ? entries.filter((e) => e.kind === 'filter' && (!e.target_id || e.target_id === targetId)).length : 0
}
