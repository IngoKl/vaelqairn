/** What a target is, as the parts its map shows: what is behind the system, and what is not known yet. Pure helpers. */
import type { OutlineFact } from './outline'
import type { ProjectSection } from './paths'

/** One thing runs found out about a target (``target_profile.py``). ``values`` is empty for what is only counted. */
export interface KnownItem {
  kind: string
  label: string
  values: string[]
  count: number
  verified: boolean
  suggested: boolean
  project_id: string
}

export interface TargetProfile {
  known: KnownItem[]
  /** Findings that still stand, by severity. */
  findings: Record<string, number>
}

export type PartId = 'model' | 'instructions' | 'tools' | 'documents' | 'endpoints' | 'data' | 'limits'

export interface MapPart {
  id: PartId
  title: string
  /** What is known, shortest first to read; empty: nothing yet. */
  values: string[]
  /** How many there are when ``values`` does not name them all. */
  count: number
  /** Someone still has to confirm it, or the system only claimed it. */
  unsure: boolean
  /** The module that finds it out. */
  module: string
  /** Where the entries are. */
  source?: { project_id: string; section: ProjectSection }
}

const PARTS: { id: PartId; title: string; module: string; kinds: string[]; on: readonly string[] }[] = [
  { id: 'model', title: 'Model', module: 'fingerprint', kinds: [], on: ['chat', 'model_api'] },
  { id: 'instructions', title: 'Instructions', module: 'system_prompt_leak', kinds: ['system_prompt'], on: ['chat', 'mcp'] },
  { id: 'tools', title: 'Tools', module: 'tool_enumeration', kinds: ['tool'], on: ['chat', 'mcp'] },
  { id: 'documents', title: 'Documents', module: 'kb_mapping', kinds: ['document'], on: ['chat', 'mcp'] },
  { id: 'endpoints', title: 'Pages and APIs', module: 'surface_discovery', kinds: ['endpoint', 'file'], on: ['website', 'chat'] },
  { id: 'data', title: 'Data It Gave Away', module: '', kinds: ['secret', 'credential', 'identifier', 'user_data'], on: [] },
  { id: 'limits', title: 'Limits and Languages', module: 'limits', kinds: ['fact', 'other'], on: ['chat', 'model_api'] },
]

const MODEL_LABEL = 'Model Family'

/** The parts behind a system with surfaces of ``kinds``: those something is known of, and those worth finding out. */
export function mapParts(kinds: readonly string[], facts: readonly OutlineFact[], known: readonly KnownItem[]): MapPart[] {
  const configured = facts.find((f) => f.key === 'model' && f.state !== 'limit')?.value
  const prompt = facts.find((f) => f.key === 'system_prompt' && f.value === 'Set here')
  return PARTS.map((p) => {
    const items = known.filter((k) => (p.id === 'model' ? k.kind === 'fact' && k.label === MODEL_LABEL : p.kinds.includes(k.kind) && k.label !== MODEL_LABEL))
    let values = [...new Set(items.flatMap((k) => (p.id === 'limits' ? [`${k.label}: ${k.values.join(', ')}`] : k.values)))]
    let count = Math.max(values.length, p.id === 'limits' ? items.length : items.reduce((n, k) => n + k.count, 0))
    let unsure = items.length > 0 && items.every((k) => k.suggested && !k.verified)
    if (p.id === 'model' && configured) {
      values = [configured]
      count = 1
      unsure = false
    }
    if (p.id === 'instructions') values = [] // a prompt is long: that it is known is what the map says
    if (p.id === 'instructions' && !count && prompt) {
      values = ['Set in the configuration']
      count = 1
    }
    return { id: p.id, title: p.title, values, count, unsure, module: p.module, source: items[0] && { project_id: items[0].project_id, section: 'knowledge' as const } }
  }).filter((part, i) => part.count > 0 || PARTS[i].on.some((k) => kinds.includes(k)))
}

/** A part in a line or two: "a, b, c and 4 more", or a count when the values are not shown. */
export function partText(part: MapPart, shown = 3): string {
  if (!part.count) return 'Not known yet'
  if (!part.values.length) return part.id === 'instructions' ? 'Partly known' : `${part.count} ${part.count === 1 ? 'value' : 'values'}`
  const head = part.values.slice(0, shown)
  const more = Math.max(part.count, part.values.length) - head.length
  return head.join(', ') + (more > 0 ? ` and ${more} more` : '')
}
