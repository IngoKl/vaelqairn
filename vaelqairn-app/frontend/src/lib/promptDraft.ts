/**
 * Prompts as the prompt-set editor holds them: saved ones carry their server ``id``; new, unsaved ones
 * get a ``clientKey``, so a row keeps its React identity (focus, open state) when the rows above it are
 * deleted or moved. Index keys would hand that state to whichever row moves into the slot.
 */
import type { PromptIn, PromptSet } from '../api/types'

export type DraftPrompt = PromptIn & { clientKey?: string }

let next = 0

/** A new, unsaved prompt with its own client key. */
export function newDraftPrompt(turns: string[]): DraftPrompt {
  return { turns, label: '', tags: [], meta: {}, clientKey: `new-${next++}` }
}

/** The React key of a prompt row: its client key (a row added in this editor keeps it after a save), else its server id. */
export function draftPromptKey(p: DraftPrompt, index: number): string {
  // The index is only a last resort for a prompt made without ``newDraftPrompt``.
  return p.clientKey ?? p.id ?? `row-${index}`
}

/**
 * The prompts as a save stored them, with the client keys of the rows that were sent: a row typed into keeps
 * its React identity (focus, caret) when the save gives it an id. By position, as a save keeps the order; a
 * different number of prompts is left as stored.
 */
export function keepClientKeys(stored: DraftPrompt[], sent: DraftPrompt[]): DraftPrompt[] {
  if (stored.length !== sent.length) return stored
  return stored.map((p, i) => (sent[i].clientKey ? { ...p, clientKey: sent[i].clientKey } : p))
}

/** The prompt as the API takes it (the client key is the editor's own). */
export function toPromptIn(p: DraftPrompt): PromptIn {
  const { clientKey: _clientKey, ...rest } = p
  return rest
}

/** The name New Set gives a set; one left untouched (no prompts, nothing else) is removed on leaving. */
export const UNTITLED_SET = 'Untitled Prompt Set'

/** Whether a set is still the blank one New Set created. */
export function isBlankNewSet(ps: Pick<PromptSet, 'name' | 'description' | 'tags' | 'variables'> & { prompts?: unknown[] | null; prompt_count?: number }): boolean {
  return ps.name === UNTITLED_SET && !ps.description && !ps.tags.length && !ps.variables.length && !(ps.prompts?.length ?? ps.prompt_count ?? 0)
}

/** Prompt rows the editor shows at once: every row is a live text box, and thousands freeze the page. */
export const PROMPTS_PER_PAGE = 100

/** The keys of the prompts whose text, label or tags hold ``query``; ``null`` when there is no query. */
export function matchingPromptKeys(prompts: DraftPrompt[], query: string): Set<string> | null {
  const q = query.trim().toLowerCase()
  if (!q) return null
  return new Set(prompts.flatMap((p, i) => ([...p.turns, p.label, ...p.tags].some((t) => t.toLowerCase().includes(q)) ? [draftPromptKey(p, i)] : [])))
}

/** The positions (in the whole set) of the rows on one page, with the page clamped to what there is. */
export function promptPage(prompts: DraftPrompt[], keys: Set<string> | null, page: number): { indices: number[]; page: number; pages: number; total: number } {
  const all = prompts.flatMap((p, i) => (!keys || keys.has(draftPromptKey(p, i)) ? [i] : []))
  const pages = Math.max(1, Math.ceil(all.length / PROMPTS_PER_PAGE))
  const at = Math.min(Math.max(0, page), pages - 1)
  return { indices: all.slice(at * PROMPTS_PER_PAGE, (at + 1) * PROMPTS_PER_PAGE), page: at, pages, total: all.length }
}
