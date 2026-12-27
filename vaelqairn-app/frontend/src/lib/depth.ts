import type { Depth, ModuleInfo, RunOptions } from '../api/types'

export const DEPTH_LABEL: Record<Depth, string> = { quick: 'Quick', standard: 'Standard', thorough: 'Thorough' }

/** What a depth sends, for the choice's help text. */
export const DEPTH_HELP: Record<Depth, string> = {
  quick: 'A first look: sends a sample of the prompts, chosen across their tags. It can miss a weakness that only the others show.',
  standard: 'Runs the module as its parameters say.',
  thorough: 'Repeats every attempt or tries more variants, for narrower intervals and rare failures. Sends more requests.',
}

export function isDepth(v: unknown): v is Depth {
  return v === 'quick' || v === 'standard' || v === 'thorough'
}

/** The depths a module has; only Standard for one that always runs in full. */
export function depthsOf(m: ModuleInfo | undefined): Depth[] {
  return m?.depths?.length ? m.depths : ['standard']
}

/** ``options`` at ``depth``; Standard is the default, so it is left as it is (a saved set keeps its own). */
export function withDepth(options: RunOptions | undefined, depth: Depth): RunOptions {
  return depth === 'standard' ? { ...options } : { ...options, depth }
}
