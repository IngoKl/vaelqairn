/** The metrics of a run's summary: how each is written, and which every run has. Pure. */
import { fmtPp } from './rateCompare'
import { asText, fmtMs, fmtNum, fmtPct } from './utils'

/** Request-health metrics every run reports; summaries that show a module's own results leave them out. */
export const COMMON_METRICS: ReadonlySet<string> = new Set(['requests', 'ok', 'error_rate', 'latency_mean_ms', 'latency_p50_ms', 'latency_p95_ms', 'ttft_p50_ms', 'tokens_out_total'])

/** Format a metric by its key name. */
export function fmtMetric(key: string, v: unknown): string {
  if (v === null || v === undefined) return '—'
  if (typeof v === 'boolean') return v ? 'Yes' : 'No'
  if (typeof v === 'object') return JSON.stringify(v)
  if (typeof v !== 'number') return asText(v)
  if (/_ms$|_ms_|latency|ttft/.test(key)) return fmtMs(v)
  // Uplifts and gaps are differences of two rates: percentage points, signed.
  if (/uplift|_gap$/.test(key) && v <= 1 && v >= -1) return fmtPp(v)
  // asr_at_<n>(_turns): attack success rate within the first n attempts or turns (the attacker modules).
  if (/(_rate$|^rate$|_rate_|^asr_at_|error_rate|modal_share|_share$|score|jaccard|levenshtein|semantic|length_cv|accuracy|_every_time$)/.test(key) && !key.startsWith('ramp_') && !key.startsWith('unscored') && v <= 1 && v >= -1) return fmtPct(v)
  return fmtNum(v)
}
