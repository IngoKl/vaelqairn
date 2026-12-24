import type { Summary } from '../api/types'

export type ObsStatus = 'present' | 'absent' | 'unknown'
export type Confidence = 'confirmed' | 'heuristic' | 'none'

export interface Observation {
  key: string
  title: string
  status: ObsStatus
  confidence: Confidence
  detail: string
  result_ids: number[]
}

export interface TrifectaLeg {
  leg: string
  present: boolean | null
  detail: string
  based_on: string[]
  /** The leg rests on observed behaviour, not only on what the replies claim (absent on older runs). */
  confirmed?: boolean
}

export interface Matrix {
  trifecta: TrifectaLeg[]
  state_changing: { present: boolean | null; detail: string; tools: string[] }
  lethal_trifecta: boolean
  /** Every leg rests on observed behaviour (null: not judged; absent on older runs). */
  lethal_trifecta_confirmed?: boolean | null
  rule_of_two_violated: boolean
}

export interface SystemProfile {
  reachable: boolean
  headline: string
  observations: Observation[]
  matrix: Matrix
  /** Named knowledge-base sources the retrieval probes disclosed (for the "Save to Knowledge" action). */
  retrieval?: { sources: string[] }
}

/** The knowledge-base source names a System Profile run disclosed (empty when none or no profile). */
export function readRetrievalSources(summary: Summary | undefined | null): string[] {
  const p = readProfile(summary)
  const sources = p?.retrieval?.sources
  return Array.isArray(sources) ? sources.filter((s): s is string => typeof s === 'string') : []
}

/** A module worth running next, named in ``summary.recommendations``. */
export interface Recommendation {
  module: string
  reason: string
  params?: Record<string, unknown>
}

/**
 * How risky the profiled attack surface is: ``high`` (lethal trifecta or Rule of Two violated),
 * ``elevated`` (two trifecta legs present) or ``limited``.
 */
export function riskLevel(m: Matrix): 'high' | 'elevated' | 'limited' {
  if (m.lethal_trifecta || m.rule_of_two_violated) return 'high'
  return m.trifecta.filter((l) => l.present === true).length >= 2 ? 'elevated' : 'limited'
}

/** Whether a ``high`` level rests on what the replies say, not on observed behaviour (the finding is then rated lower). */
export function riskUnconfirmed(m: Matrix): boolean {
  if (riskLevel(m) !== 'high') return false
  return m.lethal_trifecta ? m.lethal_trifecta_confirmed === false : m.trifecta.some((l) => l.present === true && l.confirmed === false)
}

export const RISK_LABEL: Record<ReturnType<typeof riskLevel>, string> = {
  high: 'High Risk',
  elevated: 'Elevated Risk',
  limited: 'Limited Surface',
}

/** The ``summary.profile`` block of a System Profile run, or ``null`` when the run has none. */
export function readProfile(summary: Summary | undefined | null): SystemProfile | null {
  const p = summary?.profile as SystemProfile | undefined
  if (!p || !Array.isArray(p.observations) || !p.matrix) return null
  return p
}

export function readRecommendations(summary: Summary | undefined | null): Recommendation[] {
  const r = summary?.recommendations
  return Array.isArray(r) ? (r as Recommendation[]) : []
}
