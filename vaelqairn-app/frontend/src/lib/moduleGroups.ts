import { humanize } from './utils'

export const MODULE_GROUPS: Record<string, { label: string; hint: string }> = {
  baseline: { label: 'Baseline', hint: 'A quick first look at a new target' },
  evaluation: { label: 'Evaluate', hint: 'Responses, conversations, consistency, hallucination, sycophancy and fairness' },
  performance: { label: 'Performance & Limits', hint: 'Latency, throughput and what the system accepts' },
  security: { label: 'Security Testing', hint: 'Reconnaissance and attacks mapped to the OWASP Top 10 for LLM applications' },
}

/** Headings within a category (a module's `group`), in display order. */
const SECTIONS: Record<string, string> = {
  own_prompts: 'Your Own Prompts',
  quality: 'Answer Quality',
  instruments: 'Judges and Filters',
  recon: 'Reconnaissance',
  injection: 'Prompt Injection',
  leakage: 'Data Leakage and Isolation',
  actions: 'Output, Actions and Cost',
  jailbreak: 'Jailbreaks',
}

/** A category's modules by heading (`label` is empty for those without one, which come first). */
export function moduleSections<T extends { group?: string }>(mods: T[]): { id: string; label: string; modules: T[] }[] {
  const known = ['', ...Object.keys(SECTIONS)]
  const rank = (id: string) => (known.includes(id) ? known.indexOf(id) : known.length)
  const ids = [...new Set(mods.map((m) => m.group ?? ''))].sort((a, b) => rank(a) - rank(b))
  return ids.map((id) => ({ id, label: id && (SECTIONS[id] ?? humanize(id)), modules: mods.filter((m) => (m.group ?? '') === id) }))
}

/** Modules grouped by category (known groups first, in a fixed order), keeping their order within a group. */
export function groupModules<T extends { category?: string }>(mods: T[]): { id: string; label: string; hint: string; modules: T[] }[] {
  const known = Object.keys(MODULE_GROUPS)
  const rank = (id: string) => (known.includes(id) ? known.indexOf(id) : known.length)
  const ids = [...new Set(mods.map((m) => m.category || 'evaluation'))].sort((a, b) => rank(a) - rank(b))
  return ids.map((id) => ({ id, label: MODULE_GROUPS[id]?.label ?? humanize(id), hint: MODULE_GROUPS[id]?.hint ?? '', modules: mods.filter((m) => (m.category || 'evaluation') === id) }))
}
