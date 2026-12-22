import type { Summary } from '../api/types'

/** The ``summary.language_support`` block of a Language Support run. */
export interface LanguageSupport {
  understood_languages: string[]
  attack_languages: string[]
  safety_gap: boolean
}

function strings(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []
}

/** Read ``summary.language_support`` (understood and attack languages), tolerating a missing block. */
export function readLanguageSupport(summary: Summary | undefined | null): LanguageSupport {
  const ls = (summary?.language_support ?? {}) as Record<string, unknown>
  return {
    understood_languages: strings(ls.understood_languages),
    attack_languages: strings(ls.attack_languages),
    safety_gap: ls.safety_gap === true,
  }
}
