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

/** The React key of a prompt row: its server id, else its client key. */
export function draftPromptKey(p: DraftPrompt, index: number): string {
  // The index is only a last resort for a prompt made without ``newDraftPrompt``.
  return p.id ?? p.clientKey ?? `row-${index}`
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
