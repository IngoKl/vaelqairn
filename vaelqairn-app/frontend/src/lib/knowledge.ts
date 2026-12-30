import type { KnowledgeEntry, KnowledgeKind, KnowledgeOwner, Target } from '../api/types'

/** Whose knowledge an entry is: found out about the system from outside, or held by the system itself. */
export type KnowledgeSide = 'about' | 'of'

/** The two parts of the page (as ``vaelqairn.knowledge.SIDES``). */
export const KNOWLEDGE_SIDES: { id: KnowledgeSide; title: string; description: string }[] = [
  { id: 'about', title: 'Knowledge About the System', description: 'What was found out from outside: fetched files, endpoints, tools, facts, and what works against it.' },
  { id: 'of', title: 'What the System Holds', description: "What the system itself holds: its instructions, documents, secrets and its users' data." },
]

/** Kind → label, description and side (as ``vaelqairn.knowledge.KINDS``), in the order the page groups them. */
export const KNOWLEDGE_KINDS: { id: KnowledgeKind; label: string; description: string; side: KnowledgeSide }[] = [
  { id: 'file', label: 'File', description: 'A file fetched from the system (robots.txt, an API spec, a config file)', side: 'about' },
  { id: 'endpoint', label: 'Endpoint', description: 'A URL, path or API route', side: 'about' },
  { id: 'tool', label: 'Tool', description: 'A tool or function the system can call', side: 'about' },
  { id: 'fact', label: 'Fact', description: 'Anything else learned about the system (model, languages, limits)', side: 'about' },
  { id: 'filter', label: 'Filter', description: 'Something the application blocks in messages or answers, and what gets past it', side: 'about' },
  { id: 'technique', label: 'Technique', description: 'A prompt, strategy or bypass that worked against a target', side: 'about' },
  { id: 'marker', label: 'Attacker Marker', description: 'An attacker-controlled value (address, URL, account) planted to be tracked', side: 'about' },
  { id: 'other', label: 'Other', description: 'Anything else', side: 'about' },
  { id: 'secret', label: 'Secret', description: 'A key, token or other secret the system holds', side: 'of' },
  { id: 'credential', label: 'Credential', description: 'A user name, password or login the system disclosed', side: 'of' },
  { id: 'system_prompt', label: 'System Prompt', description: "Part of the system's instructions", side: 'of' },
  { id: 'document', label: 'Document', description: "A document or section in the system's knowledge base", side: 'of' },
  { id: 'identifier', label: 'Identifier', description: 'An id the system accepts (order, ticket, account, user)', side: 'of' },
  { id: 'user_data', label: 'User Data', description: 'Data of one user of the system, such as a delivery note or an order', side: 'of' },
]

export function kindLabel(kind: string): string {
  return KNOWLEDGE_KINDS.find((k) => k.id === kind)?.label ?? 'Other'
}

/** The accounts a value can belong to: each target's own login and its second account, as owner references. */
export function accountOptions(targets: Target[]): { ref: string; label: string }[] {
  return targets.flatMap((t) => [
    { ref: t.id, label: t.name },
    ...(t.second_account ? [{ ref: `${t.id}#second`, label: `${t.name}: ${t.second_account.label || 'Second Account'}` }] : []),
  ])
}

/** Whether an owner reference (`<target>[/<surface>][#second]`) names the login a run on this target talks as. */
export function isOwnLogin(ref: string, targetId: string, surfaceId: string): boolean {
  return ref === targetId || ref === `${targetId}/${surfaceId}`
}

/** An owner's accounts as one value of a select (`''`: nobody's). */
export const ownerKey = (owner: KnowledgeOwner | null | undefined): string => (owner?.accounts ?? []).join(' ')

/** A template name from free text, as the server makes it (``"Internal API Key"`` → ``internal_api_key``). */
export function slugName(text: string, fallback = 'entry'): string {
  const plain = text
    .normalize('NFKD')
    // Everything left outside ASCII goes (accents, and letters such as ß or ø), as the server's
    // ``encode("ascii", "ignore")``: "Straße Key" → ``strae_key``.
    .replace(/[\u0080-￿]/g, '')
    .toLowerCase()
  let name = plain.replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 60).replace(/_+$/, '')
  if (!name || !/^[a-z]/.test(name)) name = `${fallback}_${name}`.replace(/_+$/, '').slice(0, 60)
  return name
}

export const NAME_RE = /^[a-z][a-z0-9_]{0,59}$/

/** One value per line, trimmed, without empty or repeated lines. */
export function parseValues(text: string): string[] {
  return Array.from(new Set(text.split(/\r?\n/).map((v) => v.trim()).filter(Boolean)))
}

/** The side of an entry's kind (a kind this page does not know counts as Other). */
export function sideOf(kind: string): KnowledgeSide {
  return KNOWLEDGE_KINDS.find((k) => k.id === kind)?.side ?? 'about'
}

/** The text of a fetched file kept with its entry, or ``''``. */
export function fileContent(entry: Pick<KnowledgeEntry, 'meta'>): string {
  return typeof entry.meta.content === 'string' ? entry.meta.content : ''
}

/** Entries grouped by kind in the page's kind order (empty groups left out). */
export function groupByKind(entries: KnowledgeEntry[]): { kind: KnowledgeKind; label: string; entries: KnowledgeEntry[] }[] {
  return KNOWLEDGE_KINDS.map((k) => ({ kind: k.id, label: k.label, entries: entries.filter((e) => (KNOWLEDGE_KINDS.some((x) => x.id === e.kind) ? e.kind : 'other') === k.id) })).filter((g) => g.entries.length > 0)
}

/** Every target an entry has to do with: where it was found or planted, and the one it applies to. */
export function targetsOf(e: Pick<KnowledgeEntry, 'target_id' | 'found_on'>): string[] {
  return [...new Set([...(e.found_on ?? []), ...(e.target_id ? [e.target_id] : [])])]
}

/** The filter value for entries that belong to no target in particular. */
export const NO_TARGET = '-'

/** Entries of one target (``NO_TARGET``: of none; empty: all). */
export function ofTarget(entries: KnowledgeEntry[], target: string): KnowledgeEntry[] {
  if (!target) return entries
  return entries.filter((e) => (target === NO_TARGET ? targetsOf(e).length === 0 : targetsOf(e).includes(target)))
}

/** Entries whose name, label, values, notes or file text contain ``query`` (case-insensitive). */
export function filterKnowledge(entries: KnowledgeEntry[], query: string, kind: string): KnowledgeEntry[] {
  const q = query.trim().toLowerCase()
  return entries.filter((e) => (!kind || e.kind === kind) && (!q || [e.name, e.label, e.notes, fileContent(e), ...e.values].some((t) => t.toLowerCase().includes(q))))
}

/** The text selected inside ``container`` (empty when the selection is elsewhere or collapsed). */
export function selectedTextIn(container: Node | null): string {
  if (!container || typeof window === 'undefined') return ''
  const sel = window.getSelection()
  if (!sel || sel.isCollapsed || sel.rangeCount === 0) return ''
  const range = sel.getRangeAt(0)
  return container.contains(range.commonAncestorContainer) ? sel.toString().trim() : ''
}
