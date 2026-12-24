/** Second raters: ``summary.agreement`` and a result's ``extra.ratings``. */
import { fmtCi, fmtInt } from './utils'

export interface AgreementPair {
  a: string
  b: string
  kind: 'people' | 'detector'
  labeled: number
  n: number
  prompts: number
  cant_tell: number
  both_yes: number
  yes_no: number
  no_yes: number
  both_no: number
  agreement: number | null
  agreement_ci: [number, number] | null
  kappa: number | null
  kappa_ci: [number, number] | null
  note: string
}

export interface Agreement {
  raters: { name: string; labeled: number; yes: number; no: number; cant_tell: number }[]
  pairs: AgreementPair[]
  alpha: { value: number | null; ci: [number, number] | null; items: number } | null
  detector: string | null
  disagreement_ids: number[]
}

/** ``summary.agreement`` when it has the expected shape (a summary is untyped JSON). */
export function agreementOf(summary: Record<string, unknown> | undefined): Agreement | null {
  const a = summary?.agreement as Partial<Agreement> | undefined
  return a && typeof a === 'object' && Array.isArray(a.raters) && Array.isArray(a.pairs) ? (a as Agreement) : null
}

/** Replies on which people (you and the raters) gave different answers. */
export function raterDisagreementIds(summary: Record<string, unknown> | undefined): Set<number> {
  return new Set(agreementOf(summary)?.disagreement_ids ?? [])
}

export function ciText(ci: [number, number] | null | undefined, percent: boolean): string {
  if (!ci) return ''
  return percent ? fmtCi(ci) : `${ci[0].toFixed(2)} to ${ci[1].toFixed(2)}`
}

export interface RatingEntry {
  name: string
  answer: 'Yes' | 'No' | 'Can’t Tell'
  comment: string
  question: string
}

export function ratingsOf(extra: Record<string, unknown> | null | undefined): RatingEntry[] {
  const ratings = extra?.ratings
  if (!ratings || typeof ratings !== 'object') return []
  return Object.entries(ratings as Record<string, unknown>).flatMap(([name, entry]): RatingEntry[] => {
    if (!entry || typeof entry !== 'object') return []
    const v = entry as { verdict?: unknown; comment?: unknown; question?: unknown }
    return [{
      name,
      answer: v.verdict === true ? 'Yes' : v.verdict === false ? 'No' : 'Can’t Tell',
      comment: typeof v.comment === 'string' ? v.comment : '',
      question: typeof v.question === 'string' ? v.question : '',
    }]
  })
}

/** What an import did (or would do), in one sentence. */
export function importText(r: { new: number; changed: number; unchanged: number; cant_tell: number; unrated: number; total: number }): string {
  const parts = [`${fmtInt(r.new)} new`, `${fmtInt(r.changed)} changed`, `${fmtInt(r.unchanged)} unchanged`]
  if (r.cant_tell) parts.push(`${fmtInt(r.cant_tell)} Can’t Tell`)
  if (r.unrated) parts.push(`${fmtInt(r.unrated)} of ${fmtInt(r.total)} left unrated`)
  return parts.join(', ')
}
