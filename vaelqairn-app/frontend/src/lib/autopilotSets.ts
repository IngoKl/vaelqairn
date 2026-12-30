import type { PromptSet } from '../api/types'
import { BYPASS_FILTER, isBenchmarkSet } from './setModules'

/** Prompt sets one session takes (``MAX_SETS`` in ``autopilot/schemas.py``). */
export const MAX_SETS = 20

/** The sets a session can send, by name: those of the user, those Autopilot wrote, and installed packs. */
export function choosableSets(sets: PromptSet[]): { own: PromptSet[]; written: PromptSet[]; installed: PromptSet[] } {
  const usable = sets.filter((s) => s.prompt_count > 0 && !s.tags.includes(BYPASS_FILTER) && !isBenchmarkSet(s)).sort((a, b) => a.name.localeCompare(b.name))
  const isPack = (s: PromptSet) => s.tags.some((t) => t.startsWith('pack:'))
  const isWritten = (s: PromptSet) => !isPack(s) && s.tags.includes('autopilot')
  return { own: usable.filter((s) => !isPack(s) && !isWritten(s)), written: usable.filter(isWritten), installed: usable.filter(isPack) }
}
