/**
 * The Prompt Set cell of a run (Runs, Compare, New Run's summary). Pure helper, so the three places
 * show the same text and the same fallback.
 */

/** Shown when a run has no prompt set and its module runs its built-in pack instead. */
export const BUILT_IN_PACK_LABEL = 'Built-In Pack'

/** Tooltip for the built-in label: says where the prompts come from. */
export const BUILT_IN_PACK_HINT = 'No prompt set was chosen: the module runs its built-in test data pack.'

export interface PromptSetCell {
  text: string
  /** True for the built-in fallback, so a table can mute it. */
  builtIn: boolean
}

/**
 * The name of the set a run used, else the built-in pack label when its module has one, else a dash
 * (the module uses no prompt set at all).
 */
export function promptSetCell(setName: string | null | undefined, moduleHasPack: boolean): PromptSetCell {
  if (setName) return { text: setName, builtIn: false }
  if (moduleHasPack) return { text: BUILT_IN_PACK_LABEL, builtIn: true }
  return { text: '—', builtIn: false }
}

/** The run of ``ids`` an API error names as not found (deleted since the link was made). */
export function missingRunId(message: string, ids: string[]): string | null {
  const id = /^Run (\S+) not found/.exec(message)?.[1]
  return id && ids.includes(id) ? id : null
}
