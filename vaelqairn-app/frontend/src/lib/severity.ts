/** Finding severities: their order, label and badge colour, the one list every view uses. Pure. */
import type { Severity } from '../api/types'

/** Worst first. */
export const SEVERITIES: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'info']

/** The badge tone of each severity (a ``Tone`` of components/ui.tsx). */
export const SEVERITY_TONE: Record<Severity, 'err' | 'warn' | 'info' | 'neutral'> = { critical: 'err', high: 'err', medium: 'warn', low: 'info', info: 'neutral' }

/** Whether a CVSS rating is two or more steps from the severity: worth a second look, not an error. */
export const farApart = (severity: Severity, rating: Severity) => Math.abs(severityRank(severity) - severityRank(rating)) >= 2

/** Display label of a severity ("critical" → "Critical"). */
export const severityLabel = (s: string) => s.charAt(0).toUpperCase() + s.slice(1)

/** Rank of a severity, 0 = critical; an unknown one ranks after ``info``. */
export function severityRank(s: string): number {
  const i = (SEVERITIES as readonly string[]).indexOf(s)
  return i < 0 ? SEVERITIES.length : i
}
